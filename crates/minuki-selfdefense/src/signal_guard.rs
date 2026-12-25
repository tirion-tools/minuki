//! Authenticated termination signal trap (Unix `SIGTERM`/`SIGHUP`).
//!
//! When tamper-lock is enabled, a daemon ignores unsolicited `SIGTERM`/`SIGHUP` signals
//! (such as malware running `pkill minuki-vault`) and raises [`TamperKind::UnexpectedKillSignal`].
//! Legitimate shutdowns (from the Minuki UI/CLI or uninstaller) first write a matching
//! 256-bit random shutdown token to `token_path` (`0600` perms).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;

use crate::{TamperAlert, TamperKind};

/// Pollable guard tracking unsolicited termination signals.
pub struct SignalGuard {
    expected_token: String,
    token_path: PathBuf,
    term_flag: Arc<AtomicBool>,
    hup_flag: Arc<AtomicBool>,
}

/// Decision returned by [`SignalGuard::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalAction {
    Continue,
    AuthorizedShutdown,
    TamperDetected(TamperAlert),
}

impl SignalGuard {
    /// Install `SIGTERM` and `SIGHUP` traps and generate a fresh per-run 256-bit shutdown nonce.
    /// The expected nonce is written to `expected_token_out` (or held in memory and authorized
    /// via [`authorize_shutdown`]).
    pub fn install(token_path: PathBuf) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; 32];
        rng.fill(&mut raw).map_err(|_| "OS CSPRNG failed".to_string())?;
        let expected_token = base64::engine::general_purpose::STANDARD.encode(raw);

        let term_flag = Arc::new(AtomicBool::new(false));
        let hup_flag = Arc::new(AtomicBool::new(false));

        #[cfg(unix)]
        {
            signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&term_flag))
                .map_err(|e| format!("register SIGTERM trap: {e}"))?;
            signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&hup_flag))
                .map_err(|e| format!("register SIGHUP trap: {e}"))?;
        }

        // Remove any stale token file from a previous run.
        let _ = fs::remove_file(&token_path);

        Ok(Self {
            expected_token,
            token_path,
            term_flag,
            hup_flag,
        })
    }

    /// Returns the 256-bit shutdown token required for an authorized graceful exit.
    pub fn expected_token(&self) -> &str {
        &self.expected_token
    }

    /// Write the authorized shutdown token to `token_path` (`0600` perms) so the next `SIGTERM`
    /// shuts down cleanly without triggering a tamper alarm.
    pub fn authorize_shutdown(&self) -> Result<(), String> {
        if let Some(parent) = self.token_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create token dir: {e}"))?;
        }
        fs::write(&self.token_path, &self.expected_token)
            .map_err(|e| format!("write shutdown token: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.token_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Poll whether a `SIGTERM`/`SIGHUP` arrived since the last check.
    pub fn poll(&self) -> SignalAction {
        let got_term = self.term_flag.swap(false, Ordering::SeqCst);
        let got_hup = self.hup_flag.swap(false, Ordering::SeqCst);
        if !got_term && !got_hup {
            return SignalAction::Continue;
        }

        if let Ok(found) = fs::read_to_string(&self.token_path) {
            let trimmed = found.trim();
            if bool::from(trimmed.as_bytes().ct_eq(self.expected_token.as_bytes())) {
                let _ = fs::remove_file(&self.token_path);
                return SignalAction::AuthorizedShutdown;
            }
        }

        let sig_name = if got_term { "SIGTERM" } else { "SIGHUP" };
        SignalAction::TamperDetected(TamperAlert::new(
            TamperKind::UnexpectedKillSignal,
            format!("unsolicited {sig_name} received without valid shutdown token"),
        ))
    }

    /// Test helper: simulate receipt of `SIGTERM` without touching OS signals.
    pub fn token_path(&self) -> &Path {
        &self.token_path
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsolicited_sigterm_triggers_tamper_alert_while_authorized_shuts_down() {
        let dir = std::env::temp_dir().join(format!("minuki-sd-sig-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tok_path = dir.join("shutdown.token");

        let guard = SignalGuard::install(tok_path.clone()).unwrap();
        assert_eq!(guard.poll(), SignalAction::Continue);

        // Simulated malware sends SIGTERM to our own PID!
        // SAFETY: sending SIGTERM to self while signal_hook flag handler is registered.
        unsafe {
            libc::raise(libc::SIGTERM);
        }
        match guard.poll() {
            SignalAction::TamperDetected(alert) => {
                assert_eq!(alert.kind, TamperKind::UnexpectedKillSignal);
            }
            other => panic!("expected TamperDetected, got {other:?}"),
        }

        // Now authorize legitimate shutdown and send SIGTERM again -> AuthorizedShutdown!
        guard.authorize_shutdown().unwrap();
        unsafe {
            libc::raise(libc::SIGTERM);
        }
        assert_eq!(guard.poll(), SignalAction::AuthorizedShutdown);

        let _ = fs::remove_dir_all(&dir);
    }
}

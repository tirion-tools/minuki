//! Mutual peer daemon watchdog, on-disk binary integrity check, and canary health verifier.
//!
//! Each Minuki background daemon (`minuki-guard`, `minuki-vault`) periodically writes an
//! HMAC-authenticated heartbeat file. Its peer verifies the heartbeat and binary SHA-256:
//! if malware `SIGKILL`s one daemon, modifies its binary, or deletes canary tripwires, the
//! surviving peer raises an immediate plain-English [`TamperAlert`].

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::integrity::sha256_file_hex;
use crate::{TamperAlert, TamperKind};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub service: String,
    pub pid: u32,
    pub exe_sha256: String,
    pub unix_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedHeartbeat {
    payload_json: String,
    hmac_b64: String,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Write an HMAC-authenticated heartbeat for `service` inside `run_dir`.
pub fn write_heartbeat(
    run_dir: &Path,
    service: &str,
    exe_sha256: &str,
    hmac_key: &[u8; 32],
) -> Result<PathBuf, String> {
    fs::create_dir_all(run_dir).map_err(|e| format!("create run dir: {e}"))?;
    let hb = Heartbeat {
        service: service.to_string(),
        pid: std::process::id(),
        exe_sha256: exe_sha256.to_string(),
        unix_secs: now_unix_secs(),
    };
    let payload_json = serde_json::to_string(&hb).map_err(|e| e.to_string())?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&key, payload_json.as_bytes());
    let env = SignedHeartbeat {
        payload_json,
        hmac_b64: base64::engine::general_purpose::STANDARD.encode(tag.as_ref()),
    };
    let path = run_dir.join(format!("{service}.hb"));
    let text = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| format!("write heartbeat: {e}"))?;
    Ok(path)
}

/// Verify a peer daemon's heartbeat file is authentic and fresher than `max_stale_secs`.
pub fn verify_peer_heartbeat(
    run_dir: &Path,
    peer_service: &str,
    hmac_key: &[u8; 32],
    now_secs: u64,
    max_stale_secs: u64,
) -> Result<Heartbeat, TamperAlert> {
    let path = run_dir.join(format!("{peer_service}.hb"));
    let raw = fs::read_to_string(&path).map_err(|e| {
        TamperAlert::new(
            TamperKind::PeerDaemonKilled,
            format!("peer={peer_service} heartbeat missing: {e}"),
        )
    })?;
    let env: SignedHeartbeat = serde_json::from_str(&raw).map_err(|e| {
        TamperAlert::new(
            TamperKind::PeerDaemonKilled,
            format!("peer={peer_service} heartbeat corrupted: {e}"),
        )
    })?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(env.hmac_b64.trim())
        .map_err(|_| {
            TamperAlert::new(
                TamperKind::PeerDaemonKilled,
                format!("peer={peer_service} heartbeat HMAC invalid base64"),
            )
        })?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    hmac::verify(&key, env.payload_json.as_bytes(), &sig).map_err(|_| {
        TamperAlert::new(
            TamperKind::PeerDaemonKilled,
            format!("peer={peer_service} heartbeat HMAC forged"),
        )
    })?;
    let hb: Heartbeat = serde_json::from_str(&env.payload_json).map_err(|e| {
        TamperAlert::new(
            TamperKind::PeerDaemonKilled,
            format!("peer={peer_service} heartbeat payload invalid: {e}"),
        )
    })?;

    if now_secs.saturating_sub(hb.unix_secs) > max_stale_secs {
        return Err(TamperAlert::new(
            TamperKind::PeerDaemonKilled,
            format!(
                "peer={peer_service} pid={} stale by {}s (limit {max_stale_secs}s)",
                hb.pid,
                now_secs.saturating_sub(hb.unix_secs)
            ),
        ));
    }

    Ok(hb)
}

/// Verify that our own executable on disk still matches the SHA-256 measured at startup.
pub fn verify_binary_unchanged(exe_path: &Path, expected_sha256: &str) -> Result<(), TamperAlert> {
    match sha256_file_hex(exe_path) {
        Ok(cur) if cur == expected_sha256 => Ok(()),
        Ok(cur) => Err(TamperAlert::new(
            TamperKind::BinaryModifiedOnDisk,
            format!(
                "exe={} expected_sha256={expected_sha256} current_sha256={cur}",
                exe_path.display()
            ),
        )),
        Err(e) => Err(TamperAlert::new(
            TamperKind::BinaryModifiedOnDisk,
            format!("exe={} unreadable: {e}", exe_path.display()),
        )),
    }
}

/// Verify that every canary file still exists and is non-empty; returns missing paths if tampered.
pub fn check_canaries_present(canary_paths: &[PathBuf]) -> Result<(), TamperAlert> {
    let missing: Vec<String> = canary_paths
        .iter()
        .filter(|p| !p.is_file() || fs::metadata(p).map(|m| m.len() == 0).unwrap_or(true))
        .map(|p| p.display().to_string())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(TamperAlert::new(
            TamperKind::CanaryDeleted,
            format!("missing_or_wiped_canaries={}", missing.join(",")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_watchdog_catches_stale_forged_heartbeat_and_deleted_canary() {
        let dir = std::env::temp_dir().join(format!("minuki-sd-wd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = [0x5Au8; 32];

        write_heartbeat(&dir, "minuki-guard", "abc123", &key).unwrap();
        let now = now_unix_secs();
        assert!(verify_peer_heartbeat(&dir, "minuki-guard", &key, now, 30).is_ok());

        // Stale heartbeat (peer SIGKILLed 90s ago) -> PeerDaemonKilled!
        let err = verify_peer_heartbeat(&dir, "minuki-guard", &key, now + 90, 30).unwrap_err();
        assert_eq!(err.kind, TamperKind::PeerDaemonKilled);

        // Deleted canary -> CanaryDeleted!
        let missing = dir.join("missing_canary");
        let c_err = check_canaries_present(&[missing]).unwrap_err();
        assert_eq!(c_err.kind, TamperKind::CanaryDeleted);

        let _ = fs::remove_dir_all(&dir);
    }
}

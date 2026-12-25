//! `minuki-selfdefense` — Antivirus-grade anti-tamper & self-defense primitives shared across
//! `minuki-guard`, `minuki-vault`, `minuki-radar`, and `minuki-desktop`.
//!
//! Defenses implemented (zero kernel rootkit required):
//! 1. **OS Process Hardening ([`process`])**:
//!    - Linux: `prctl(PR_SET_DUMPABLE, 0)` + `PR_SET_NO_NEW_PRIVS` (blocks same-user `ptrace`,
//!      `/proc/<pid>/mem` injection, and core dumps).
//!    - Windows: Restrictive Process DACL via `SetSecurityInfo` (`PROTECTED_DACL_SECURITY_INFORMATION`)
//!      stripping `PROCESS_TERMINATE`, `PROCESS_SUSPEND_RESUME`, `PROCESS_VM_WRITE`, and `WRITE_DAC`
//!      from standard-user malware (`taskkill /F` / `TerminateProcess` -> `ERROR_ACCESS_DENIED`).
//! 2. **HMAC-Authenticated Config & Anti-Rollback ([`integrity`])**:
//!    - Prevents malware from silently editing `~/.config/minuki/` to set `paused = true` or
//!      deleting/downgrading protection policy. Fails closed (keeps protection ON) and alerts.
//! 3. **Authenticated Signal & Kill Trap ([`signal_guard`])**:
//!    - Traps unexpected `SIGTERM`/`SIGHUP` on Unix unless a valid 256-bit shutdown token was
//!      presented first (`pkill minuki-vault` fails and fires a Tamper Alert!).
//! 4. **Mutual Peer Watchdog & Binary Integrity ([`watchdog`])**:
//!    - Detects if a peer daemon was `SIGKILL`ed, if our on-disk executable SHA-256 changed,
//!      or if decoy canary files were deleted by malware.

pub mod integrity;
pub mod process;
pub mod signal_guard;
pub mod watchdog;

use serde::{Deserialize, Serialize};

/// Plain-English tamper alert produced when malware tries to disable or kill Minuki.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperKind {
    UnexpectedKillSignal,
    ConfigTampered,
    BinaryModifiedOnDisk,
    PeerDaemonKilled,
    CanaryDeleted,
    DebuggerAttached,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperAlert {
    pub kind: TamperKind,
    pub title: String,
    pub plain_summary: String,
    pub action: String,
    pub technical_detail: String,
}

impl TamperAlert {
    pub fn new(kind: TamperKind, technical_detail: impl Into<String>) -> Self {
        let (title, plain_summary, action) = match kind {
            TamperKind::UnexpectedKillSignal => (
                "Something tried to shut down Minuki".to_string(),
                "A program on this computer sent a stop signal to turn off Minuki's protection. Minuki ignored it and stayed on.".to_string(),
                "Run a full antivirus scan right away if you did not ask Minuki to close.".to_string(),
            ),
            TamperKind::ConfigTampered => (
                "Something tried to change Minuki's protection settings".to_string(),
                "Minuki detected an unauthorized edit to its settings file (such as trying to pause protection) and rejected the change.".to_string(),
                "Protection stayed on. Run a full system scan to check for malware.".to_string(),
            ),
            TamperKind::BinaryModifiedOnDisk => (
                "Minuki's program file was modified unexpectedly".to_string(),
                "The Minuki executable on disk no longer matches what was started.".to_string(),
                "Reinstall Minuki from the official signed release and scan your computer.".to_string(),
            ),
            TamperKind::PeerDaemonKilled => (
                "A Minuki protection service was unexpectedly stopped".to_string(),
                "One of Minuki's background shields stopped unexpectedly and is being restarted automatically.".to_string(),
                "If this repeats, run a full antivirus scan.".to_string(),
            ),
            TamperKind::CanaryDeleted => (
                "Something tried to delete Minuki's security tripwires".to_string(),
                "A program deleted or altered Minuki's decoy security files. Minuki restored them automatically.".to_string(),
                "Check recent downloads and run a full antivirus scan.".to_string(),
            ),
            TamperKind::DebuggerAttached => (
                "Another program tried to inspect Minuki's memory".to_string(),
                "A debugger or memory-inspection tool attached to Minuki, which malware sometimes uses to disable security tools.".to_string(),
                "Close unknown programs and run a full antivirus scan.".to_string(),
            ),
        };
        Self {
            kind,
            title,
            plain_summary,
            action,
            technical_detail: technical_detail.into(),
        }
    }
}

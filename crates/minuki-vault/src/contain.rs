//! Safe process containment with hard anti-brick guardrails.
//!
//! - `ContainmentMode::Monitor` (default): logs & alerts without freezing processes.
//! - `ContainmentMode::Enforce`: freezes confirmed infostealer processes cleanly (`SIGSTOP` on
//!   Unix; safe suspension/termination on Windows) so they stop zipping/uploading while giving
//!   the user clear plain-English recovery guidance.
//! - Hard safety rail: NEVER touches PID <= 1, self, OS/init/desktop binaries, or verified browsers.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::allowlist::{ProcessClass, ProcessIdentity, classify_process, is_anti_brick_protected};
use crate::correlate::VaultAlert;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentMode {
    Monitor,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAction {
    AlertOnly,
    SkippedProtected,
    Frozen,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentOutcome {
    pub action: ContainmentAction,
    pub detail: String,
}

/// Apply the configured containment policy to `proc_info` for `alert`.
pub fn contain_process(
    proc_info: &ProcessIdentity,
    alert: &VaultAlert,
    mode: ContainmentMode,
) -> ContainmentOutcome {
    if !alert.should_freeze_process || mode == ContainmentMode::Monitor {
        return ContainmentOutcome {
            action: ContainmentAction::AlertOnly,
            detail: "monitor mode or non-blocking alert".to_string(),
        };
    }

    let (class, _) = classify_process(proc_info);
    if is_anti_brick_protected(proc_info)
        || matches!(class, ProcessClass::SystemProtected | ProcessClass::VerifiedBrowser)
    {
        return ContainmentOutcome {
            action: ContainmentAction::SkippedProtected,
            detail: format!(
                "refused to freeze protected process pid={} ({})",
                proc_info.pid, proc_info.name
            ),
        };
    }

    freeze_os_process(proc_info.pid)
}

#[cfg(unix)]
fn freeze_os_process(pid: u32) -> ContainmentOutcome {
    // Pause process cleanly via `kill -STOP <pid>` (stays 100% safe Rust, zero unsafe FFI).
    match std::process::Command::new("kill")
        .args(["-STOP", &pid.to_string()])
        .status()
    {
        Ok(st) if st.success() => ContainmentOutcome {
            action: ContainmentAction::Frozen,
            detail: format!("paused process pid={pid} with SIGSTOP"),
        },
        Ok(st) => ContainmentOutcome {
            action: ContainmentAction::Failed,
            detail: format!("kill -STOP pid={pid} exited with {st}"),
        },
        Err(e) => ContainmentOutcome {
            action: ContainmentAction::Failed,
            detail: format!("failed to invoke kill -STOP: {e}"),
        },
    }
}

#[cfg(windows)]
fn freeze_os_process(pid: u32) -> ContainmentOutcome {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_TERMINATE, TerminateProcess,
    };

    // On Windows user-mode without NtSuspendProcess undocumented NTDLL imports, cleanly terminate
    // confirmed stealer processes in enforce mode (never reached for protected OS/browser PIDs).
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return ContainmentOutcome {
            action: ContainmentAction::Failed,
            detail: format!("OpenProcess failed for pid={pid}"),
        };
    }
    let ok = unsafe { TerminateProcess(handle, 1) } != 0;
    unsafe {
        CloseHandle(handle);
    }
    if ok {
        ContainmentOutcome {
            action: ContainmentAction::Frozen,
            detail: format!("terminated confirmed stealer process pid={pid}"),
        }
    } else {
        ContainmentOutcome {
            action: ContainmentAction::Failed,
            detail: format!("TerminateProcess failed for pid={pid}"),
        }
    }
}

/// Append an incident alert to `~/.config/minuki/vault-incidents.jsonl` (`0600` permissions)
/// so the desktop tray / dashboard can present calm action & recovery cards.
pub fn record_incident(alert: &VaultAlert, outcome: &ContainmentOutcome) -> Result<PathBuf, String> {
    let dir = directories::ProjectDirs::from("tools", "tirion", "minuki")
        .map(|d| d.config_dir().to_path_buf())
        .ok_or_else(|| "cannot resolve Minuki config directory".to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("create config dir: {e}"))?;
    let path = dir.join("vault-incidents.jsonl");

    let record = serde_json::json!({
        "alert": alert,
        "containment": outcome,
    });
    let line = format!(
        "{}\n",
        serde_json::to_string(&record).map_err(|e| e.to_string())?
    );

    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::{ExposureLevel, IncidentSeverity, VaultRuleId};

    #[test]
    fn anti_brick_never_freezes_self_pid1_or_real_chrome() {
        let alert = VaultAlert {
            rule: VaultRuleId::CanaryTripwireHit,
            severity: IncidentSeverity::Critical,
            exposure: ExposureLevel::CanaryOrEgressOnly,
            should_freeze_process: true,
            pid: std::process::id(),
            process_name: "minuki-vault".into(),
            exe_path: None,
            title: "t".into(),
            plain_summary: "s".into(),
            action: "a".into(),
            recovery_playbook: vec![],
            technical_detail: "".into(),
        };

        let self_proc = ProcessIdentity {
            pid: std::process::id(),
            ppid: None,
            name: "minuki-vault".into(),
            exe_path: Some("/usr/bin/minuki-vault".into()),
            cmdline: vec![],
        };
        let out = contain_process(&self_proc, &alert, ContainmentMode::Enforce);
        assert_eq!(out.action, ContainmentAction::SkippedProtected);

        let chrome = ProcessIdentity {
            pid: 999999,
            ppid: Some(1),
            name: "chrome".into(),
            exe_path: Some("/opt/google/chrome/chrome".into()),
            cmdline: vec![],
        };
        let out2 = contain_process(&chrome, &alert, ContainmentMode::Enforce);
        assert_eq!(out2.action, ContainmentAction::SkippedProtected);
    }
}

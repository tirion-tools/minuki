//! Strict canonical-path process allowlisting, suspicious execution origin classification,
//! and hard anti-brick system-process guardrails.
//!
//! Security rule: NEVER trust `argv[0]` or process short name alone to allowlist a binary
//! (an infostealer can easily name itself `chrome` in `/tmp/chrome`). Allowlisting ALWAYS
//! verifies the canonical executable path on disk.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Observed identity of a local OS process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    /// Canonical on-disk path of the executable (when resolvable).
    pub exe_path: Option<String>,
    pub cmdline: Vec<String>,
}

/// Broad trust class of a process touching sensitive vaults or egressing to the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessClass {
    /// Verified OS/system core or Minuki itself (never freeze).
    SystemProtected,
    /// Verified legitimate browser installed in a standard system location.
    VerifiedBrowser,
    /// Verified legitimate CLI credential tool (`ssh`, `ssh-agent`, `git`, `gpg`, `aws`).
    VerifiedDevTool,
    /// Script interpreter or LOLBin (`python`, `bash`, `powershell`, `curl`, `node`, `mshta`).
    ScriptOrLolbin,
    /// Unrecognized native binary.
    UnknownBinary,
}

/// Risk level of the directory where the executable lives on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginRisk {
    StandardInstall,
    UserSpace,
    TempOrDownloads,
    DeletedOrUnknown,
}

/// Classify a process strictly by its canonical executable path (never by `argv[0]` alone).
pub fn classify_process(proc_info: &ProcessIdentity) -> (ProcessClass, OriginRisk) {
    let Some(raw_exe) = proc_info.exe_path.as_deref() else {
        return (ProcessClass::UnknownBinary, OriginRisk::DeletedOrUnknown);
    };
    if raw_exe.is_empty() || raw_exe.ends_with(" (deleted)") {
        return (ProcessClass::UnknownBinary, OriginRisk::DeletedOrUnknown);
    }

    let norm = raw_exe.replace('\\', "/").to_ascii_lowercase();
    let origin = classify_origin(&norm);

    if is_anti_brick_protected(proc_info) {
        return (ProcessClass::SystemProtected, origin);
    }

    // Verified browsers ONLY when located in standard OS install directories.
    if origin == OriginRisk::StandardInstall && is_verified_browser_path(&norm) {
        return (ProcessClass::VerifiedBrowser, origin);
    }

    // Verified SSH/Git/GPG/Cloud CLI tools in standard install directories.
    if origin == OriginRisk::StandardInstall && is_verified_dev_tool_path(&norm) {
        return (ProcessClass::VerifiedDevTool, origin);
    }

    // Script interpreters & Windows/Unix LOLBins (even when installed in `/usr/bin/python3`
    // or `C:\Windows\System32\WindowsPowerShell`, they should NEVER read Chrome `Login Data`!).
    if is_script_or_lolbin_path(&norm) {
        return (ProcessClass::ScriptOrLolbin, origin);
    }

    (ProcessClass::UnknownBinary, origin)
}

/// Hard anti-brick guardrail: `minuki-vault` will NEVER suspend or terminate PID 0/1, itself,
/// core OS/init processes, or desktop window managers.
pub fn is_anti_brick_protected(proc_info: &ProcessIdentity) -> bool {
    if proc_info.pid <= 1 || proc_info.pid == std::process::id() {
        return true;
    }
    let Some(raw_exe) = proc_info.exe_path.as_deref() else {
        return false;
    };
    let norm = raw_exe.replace('\\', "/").to_ascii_lowercase();
    let base = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    // Only protect critical system binaries when residing in standard OS directories.
    if classify_origin(&norm) != OriginRisk::StandardInstall {
        return false;
    }

    matches!(
        base,
        "systemd"
            | "init"
            | "dbus-daemon"
            | "dbus-broker"
            | "gnome-shell"
            | "kwin_wayland"
            | "kwin_x11"
            | "xorg"
            | "xwayland"
            | "login"
            | "sshd"
            | "minuki"
            | "minuki-guard"
            | "minuki-vault"
            | "minuki-radar"
            | "explorer.exe"
            | "winlogon.exe"
            | "csrss.exe"
            | "lsass.exe"
            | "services.exe"
            | "smss.exe"
            | "svchost.exe"
            | "dwm.exe"
            | "msmpeng.exe"
    )
}

/// Returns `true` if `proc_info` is allowed to access a real vault of `target_kind` without alert.
pub fn is_allowed_vault_accessor(
    proc_info: &ProcessIdentity,
    target_kind: crate::vault_paths::VaultTargetKind,
) -> bool {
    let (class, origin) = classify_process(proc_info);
    if origin != OriginRisk::StandardInstall {
        return false;
    }
    match target_kind {
        crate::vault_paths::VaultTargetKind::BrowserStore => {
            matches!(class, ProcessClass::VerifiedBrowser | ProcessClass::SystemProtected)
        }
        crate::vault_paths::VaultTargetKind::SshKey
        | crate::vault_paths::VaultTargetKind::CloudCredentials => {
            matches!(class, ProcessClass::VerifiedDevTool | ProcessClass::SystemProtected)
        }
        crate::vault_paths::VaultTargetKind::CryptoWallet => false,
    }
}

fn classify_origin(norm_lower: &str) -> OriginRisk {
    // High-risk staging directories commonly used by infostealers and ClickFix droppers
    const TEMP_MARKERS: &[&str] = &[
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/downloads/",
        "/appdata/local/temp/",
        "/windows/temp/",
        "/users/public/",
        "/programdata/",
    ];
    if TEMP_MARKERS.iter().any(|m| norm_lower.contains(m)) {
        return OriginRisk::TempOrDownloads;
    }

    // Standard OS-managed installation locations
    const STANDARD_PREFIXES: &[&str] = &[
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/opt/",
        "/snap/",
        "/applications/",
        "/system/",
        "c:/windows/",
        "c:/program files/",
        "c:/program files (x86)/",
    ];
    if STANDARD_PREFIXES.iter().any(|p| norm_lower.starts_with(p)) {
        return OriginRisk::StandardInstall;
    }

    OriginRisk::UserSpace
}

fn is_verified_browser_path(norm_lower: &str) -> bool {
    const BROWSER_FRAGMENTS: &[&str] = &[
        "/google/chrome/",
        "/chromium/",
        "/chromium-browser",
        "/brave.com/brave/",
        "/bravesoftware/brave-browser/",
        "/microsoft/edge/",
        "/mozilla firefox/",
        "/firefox/firefox",
        "/usr/lib/firefox",
        "/usr/bin/firefox",
        "/usr/bin/chromium",
        "/usr/bin/google-chrome",
        "/snap/firefox/",
        "/snap/chromium/",
        "/applications/google chrome.app/",
        "/applications/firefox.app/",
        "/applications/brave browser.app/",
        "/applications/safari.app/",
    ];
    BROWSER_FRAGMENTS.iter().any(|f| norm_lower.contains(f))
}

fn is_verified_dev_tool_path(norm_lower: &str) -> bool {
    let base = Path::new(norm_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        base,
        "ssh"
            | "ssh.exe"
            | "ssh-agent"
            | "ssh-agent.exe"
            | "ssh-add"
            | "git"
            | "git.exe"
            | "gpg"
            | "gpg-agent"
            | "aws"
            | "kubectl"
            | "scp"
            | "sftp"
            | "rsync"
    )
}

fn is_script_or_lolbin_path(norm_lower: &str) -> bool {
    let base = Path::new(norm_lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "deno"
            | "bun"
            | "php"
            | "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "wscript"
            | "cscript"
            | "mshta"
            | "rundll32"
            | "regsvr32"
            | "certutil"
            | "bitsadmin"
    ) || stem.starts_with("python3.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_paths::VaultTargetKind;

    #[test]
    fn canonical_path_allowlist_blocks_fake_chrome_in_tmp() {
        let real_chrome = ProcessIdentity {
            pid: 4200,
            ppid: Some(1000),
            name: "chrome".into(),
            exe_path: Some("/opt/google/chrome/chrome".into()),
            cmdline: vec![],
        };
        assert_eq!(
            classify_process(&real_chrome),
            (ProcessClass::VerifiedBrowser, OriginRisk::StandardInstall)
        );
        assert!(is_allowed_vault_accessor(&real_chrome, VaultTargetKind::BrowserStore));

        // Attacker copies stealer to `/tmp/chrome` -> NEVER allowed!
        let fake_chrome = ProcessIdentity {
            pid: 4201,
            ppid: Some(1000),
            name: "chrome".into(),
            exe_path: Some("/tmp/chrome".into()),
            cmdline: vec![],
        };
        assert_eq!(
            classify_process(&fake_chrome),
            (ProcessClass::UnknownBinary, OriginRisk::TempOrDownloads)
        );
        assert!(!is_allowed_vault_accessor(&fake_chrome, VaultTargetKind::BrowserStore));

        // System python3 reading Chrome passwords -> NEVER allowed!
        let py = ProcessIdentity {
            pid: 4202,
            ppid: Some(1000),
            name: "python3".into(),
            exe_path: Some("/usr/bin/python3.12".into()),
            cmdline: vec![],
        };
        assert_eq!(
            classify_process(&py),
            (ProcessClass::ScriptOrLolbin, OriginRisk::StandardInstall)
        );
        assert!(!is_allowed_vault_accessor(&py, VaultTargetKind::BrowserStore));

        // Anti-brick protection never protects fake `/tmp/systemd`
        let fake_systemd = ProcessIdentity {
            pid: 4203,
            ppid: Some(1000),
            name: "systemd".into(),
            exe_path: Some("/tmp/systemd".into()),
            cmdline: vec![],
        };
        assert!(!is_anti_brick_protected(&fake_systemd));
    }
}

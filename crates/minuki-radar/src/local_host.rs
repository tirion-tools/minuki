//! Local host fingerprinting: OS family/version, kernel, and high-risk installed
//! consumer browsers/tools (Chrome, Edge, Firefox, Brave, OpenSSH, 7-Zip, VLC).

use std::process::Command;

use minuki_intel::{DeviceFingerprint, InstalledSoftware};
use sysinfo::System;

/// Fingerprint the computer running `minuki-radar` (zero root/admin privileges required).
pub fn fingerprint_local_host() -> DeviceFingerprint {
    let os_name = System::name().unwrap_or_else(|| std::env::consts::OS.to_string());
    let os_version = System::os_version();
    let long_os = System::long_os_version().unwrap_or_else(|| os_name.clone());
    let host = System::host_name().unwrap_or_else(|| "this-computer".to_string());

    let os_family = canonical_os_family(&os_name);
    let installed_apps = discover_installed_apps();

    DeviceFingerprint {
        id: "local-host".to_string(),
        label: format!("This computer ({host} · {long_os})"),
        ip: None,
        mac_vendor: None,
        is_gateway: false,
        is_local_host: true,
        os_family: Some(os_family),
        os_version,
        model: None,
        installed_apps,
        services: Vec::new(),
        upnp_forwarded_ports: Vec::new(),
    }
}

fn canonical_os_family(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("windows") {
        "windows".to_string()
    } else if lower.contains("ubuntu") {
        "ubuntu".to_string()
    } else if lower.contains("debian") {
        "debian".to_string()
    } else if lower.contains("fedora") {
        "fedora".to_string()
    } else if lower.contains("mac") || lower.contains("darwin") {
        "macos".to_string()
    } else {
        std::env::consts::OS.to_string()
    }
}

fn discover_installed_apps() -> Vec<InstalledSoftware> {
    let mut out = Vec::new();

    #[cfg(target_os = "linux")]
    let candidates: &[(&str, &[&str], &[&str])] = &[
        ("chrome", &["google-chrome", "google-chrome-stable"], &["--version"]),
        ("chromium", &["chromium", "chromium-browser"], &["--version"]),
        ("firefox", &["firefox"], &["--version"]),
        ("brave", &["brave-browser"], &["--version"]),
        ("edge", &["microsoft-edge", "microsoft-edge-stable"], &["--version"]),
        ("openssh", &["ssh"], &["-V"]),
        ("7zip", &["7z", "7zz"], &["--help"]),
        ("vlc", &["vlc"], &["--version"]),
    ];

    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str], &[&str])] = &[
        (
            "chrome",
            &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
            &["--version"],
        ),
        (
            "firefox",
            &["/Applications/Firefox.app/Contents/MacOS/firefox"],
            &["--version"],
        ),
        (
            "brave",
            &["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"],
            &["--version"],
        ),
        ("openssh", &["ssh"], &["-V"]),
    ];

    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &[&str], &[&str])] = &[
        ("openssh", &["ssh.exe"], &["-V"]),
    ];

    for (app_name, bins, args) in candidates {
        for bin in *bins {
            if let Some(ver) = probe_command_version(bin, args) {
                out.push(InstalledSoftware {
                    name: (*app_name).to_string(),
                    version: ver,
                });
                break;
            }
        }
    }

    #[cfg(target_os = "windows")]
    discover_windows_browsers(&mut out);

    out
}

fn probe_command_version(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    extract_first_version(&combined)
}

#[cfg(target_os = "windows")]
fn discover_windows_browsers(out: &mut Vec<InstalledSoftware>) {
    // Read browser versions from standard Windows install paths via directory names
    // (Chrome/Edge/Brave store their exact version as the subfolder name inside `Application\`).
    let roots = [
        std::env::var("PROGRAMFILES").ok(),
        std::env::var("PROGRAMFILES(X86)").ok(),
        std::env::var("LOCALAPPDATA").ok(),
    ];
    let browsers = [
        ("chrome", "Google\\Chrome\\Application"),
        ("edge", "Microsoft\\Edge\\Application"),
        ("brave", "BraveSoftware\\Brave-Browser\\Application"),
    ];
    for (name, rel) in browsers {
        if out.iter().any(|a| a.name == name) {
            continue;
        }
        'root: for root in roots.iter().flatten() {
            let dir = std::path::Path::new(root).join(rel);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        let fname = entry.file_name().to_string_lossy().to_string();
                        if fname.split('.').count() >= 3
                            && fname.chars().all(|c| c.is_ascii_digit() || c == '.')
                        {
                            out.push(InstalledSoftware {
                                name: name.to_string(),
                                version: fname,
                            });
                            break 'root;
                        }
                    }
                }
            }
        }
    }
}

/// Extract the first `major.minor[.patch...]` version token from a CLI `--version` string.
pub fn extract_first_version(text: &str) -> Option<String> {
    for tok in text.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    }) {
        let trimmed = tok
            .trim_start_matches("OpenSSH_")
            .trim_start_matches(['v', 'V']);
        let core = trimmed.split(['-', ',']).next().unwrap_or(trimmed);
        if core.contains('.')
            && core.chars().next().is_some_and(|c| c.is_ascii_digit())
            && core
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == 'p')
        {
            return Some(core.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_versions_from_common_cli_outputs() {
        assert_eq!(
            extract_first_version("Google Chrome 134.0.6998.89 "),
            Some("134.0.6998.89".to_string())
        );
        assert_eq!(
            extract_first_version("Mozilla Firefox 136.0.1"),
            Some("136.0.1".to_string())
        );
        assert_eq!(
            extract_first_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13"),
            Some("9.6p1".to_string())
        );
    }
}

//! Auto-discovery of real sensitive browser, SSH, and cloud credential stores on the user's
//! machine (using `directories` crate — works on Linux, Windows, and macOS unprivileged).

use std::path::PathBuf;

use directories::BaseDirs;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultTargetKind {
    BrowserStore,
    SshKey,
    CloudCredentials,
    CryptoWallet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTarget {
    pub kind: VaultTargetKind,
    pub label: String,
    pub path: PathBuf,
}

/// Discover existing Chromium-family `User Data` / config directories (Chrome, Chromium, Brave, Edge).
pub fn discover_chromium_user_data_dirs() -> Vec<PathBuf> {
    let Some(base) = BaseDirs::new() else {
        return Vec::new();
    };
    let mut candidates = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let cfg = base.config_dir();
        candidates.push(cfg.join("google-chrome"));
        candidates.push(cfg.join("chromium"));
        candidates.push(cfg.join("BraveSoftware").join("Brave-Browser"));
        candidates.push(cfg.join("microsoft-edge"));
    }

    #[cfg(target_os = "windows")]
    {
        let local = base.data_local_dir();
        candidates.push(local.join("Google").join("Chrome").join("User Data"));
        candidates.push(local.join("Microsoft").join("Edge").join("User Data"));
        candidates.push(local.join("BraveSoftware").join("Brave-Browser").join("User Data"));
        candidates.push(local.join("Chromium").join("User Data"));
    }

    #[cfg(target_os = "macos")]
    {
        let app_sup = base.data_dir();
        candidates.push(app_sup.join("Google").join("Chrome"));
        candidates.push(app_sup.join("Microsoft Edge"));
        candidates.push(app_sup.join("BraveSoftware").join("Brave-Browser"));
    }

    candidates.into_iter().filter(|p| p.is_dir()).collect()
}

/// Discover real credential vaults currently present on this user's machine.
pub fn discover_real_vault_paths() -> Vec<VaultTarget> {
    let Some(base) = BaseDirs::new() else {
        return Vec::new();
    };
    let home = base.home_dir();
    let mut out = Vec::new();

    // 1. Chromium-family stores (`Local State`, `Default/Login Data`, `Default/Cookies`, `Profile */...`)
    for root in discover_chromium_user_data_dirs() {
        let local_state = root.join("Local State");
        if local_state.is_file() {
            out.push(VaultTarget {
                kind: VaultTargetKind::BrowserStore,
                label: "Browser encryption state".to_string(),
                path: local_state,
            });
        }
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname == "Default" || fname.starts_with("Profile ") {
                    let pdir = entry.path();
                    for rel in ["Login Data", "Cookies", "Network/Cookies", "Web Data"] {
                        let candidate = pdir.join(rel);
                        if candidate.is_file() {
                            out.push(VaultTarget {
                                kind: VaultTargetKind::BrowserStore,
                                label: format!("Browser {rel} ({fname})"),
                                path: candidate,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Firefox profiles (`logins.json`, `key4.db`, `cookies.sqlite`)
    let ff_roots: Vec<PathBuf> = {
        #[cfg(target_os = "linux")]
        {
            vec![
                home.join(".mozilla").join("firefox"),
                home.join("snap").join("firefox").join("common").join(".mozilla").join("firefox"),
            ]
        }
        #[cfg(target_os = "windows")]
        {
            vec![base.data_dir().join("Mozilla").join("Firefox").join("Profiles")]
        }
        #[cfg(target_os = "macos")]
        {
            vec![base.data_dir().join("Firefox").join("Profiles")]
        }
    };
    for ff_root in ff_roots {
        if let Ok(entries) = std::fs::read_dir(&ff_root) {
            for entry in entries.flatten() {
                let pdir = entry.path();
                if pdir.is_dir() {
                    for file in ["logins.json", "key4.db", "cookies.sqlite"] {
                        let candidate = pdir.join(file);
                        if candidate.is_file() {
                            out.push(VaultTarget {
                                kind: VaultTargetKind::BrowserStore,
                                label: format!("Firefox {file}"),
                                path: candidate,
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. SSH keys
    let ssh_dir = home.join(".ssh");
    for key_file in ["id_ed25519", "id_rsa", "id_ecdsa"] {
        let p = ssh_dir.join(key_file);
        if p.is_file() {
            out.push(VaultTarget {
                kind: VaultTargetKind::SshKey,
                label: format!("SSH private key ({key_file})"),
                path: p,
            });
        }
    }

    // 4. Cloud & developer credentials
    for (rel, label) in [
        (".aws/credentials", "AWS credentials"),
        (".kube/config", "Kubernetes config"),
        (".git-credentials", "Git stored credentials"),
    ] {
        let p = home.join(rel);
        if p.is_file() {
            out.push(VaultTarget {
                kind: VaultTargetKind::CloudCredentials,
                label: label.to_string(),
                path: p,
            });
        }
    }

    out
}

//! Canary / Honeypot credential tripwires (Linux, Windows, macOS — unprivileged).
//!
//! Plants realistic, clearly non-destructive decoy files in high-priority paths commodity
//! infostealers (Lumma, Vidar, RedLine, StealC, AMOS) enumerate first:
//! - Syntactically valid SQLite 3 header `Login Data` and `Cookies` inside a decoy
//!   `MinukiCanary` browser profile (never registered in Chrome's `Local State` so real Chrome
//!   never touches or displays it).
//! - Clearly synthetic decoy AWS credentials, SSH key, and crypto wallet files.
//!
//! Zero legitimate software ever reads these files -> near-zero false positives.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Category of planted canary tripwire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    BrowserLoginData,
    BrowserCookies,
    AwsCredentials,
    SshPrivateKey,
    CryptoWallet,
}

impl CanaryKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::BrowserLoginData => "decoy browser password database",
            Self::BrowserCookies => "decoy browser cookie store",
            Self::AwsCredentials => "decoy cloud credentials file",
            Self::SshPrivateKey => "decoy SSH key file",
            Self::CryptoWallet => "decoy crypto wallet file",
        }
    }
}

/// One planted decoy file monitored by `minuki-vault`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryFile {
    pub kind: CanaryKind,
    pub path: PathBuf,
}

/// Collection of active canary tripwire files for the current user.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CanarySet {
    pub root_dir: PathBuf,
    pub files: Vec<CanaryFile>,
}

impl CanarySet {
    pub fn find_by_path(&self, candidate: &Path) -> Option<&CanaryFile> {
        let cand_canon = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        self.files.iter().find(|f| {
            let f_canon = fs::canonicalize(&f.path).unwrap_or_else(|_| f.path.clone());
            f_canon == cand_canon || f.path == candidate
        })
    }
}

/// Plant the default unprivileged canary set inside the user's Minuki canary directory
/// (`~/.config/minuki/canaries` on Linux/macOS, `%APPDATA%\minuki\canaries` on Windows)
/// AND, if a real Chromium `User Data` folder exists, a quiet `MinukiCanary` profile folder
/// that real Chrome never registers or opens.
pub fn plant_default_canaries() -> Result<CanarySet, String> {
    let base = default_canary_root()
        .ok_or_else(|| "could not resolve user config directory for canaries".to_string())?;
    let mut set = plant_canaries_in(&base)?;

    // Also plant a decoy Chromium profile next to existing Chrome/Brave/Edge profiles if present
    // (unregistered in `Local State`, so the real browser never opens it, while stealers glob `*`).
    for browser_root in crate::vault_paths::discover_chromium_user_data_dirs() {
        let decoy_profile = browser_root.join("MinukiCanary");
        if let Ok(extra) = plant_chromium_profile_canaries(&decoy_profile) {
            set.files.extend(extra);
        }
    }

    Ok(set)
}

/// Plant a complete self-contained canary set inside `root_dir` (also used by tests).
pub fn plant_canaries_in(root_dir: &Path) -> Result<CanarySet, String> {
    fs::create_dir_all(root_dir)
        .map_err(|e| format!("create canary dir {}: {e}", root_dir.display()))?;
    set_private_dir_perms(root_dir);

    let mut files = Vec::new();

    // 1. Decoy Chromium profile (`Login Data` + `Cookies` with valid SQLite 3 header)
    let profile_dir = root_dir.join("ChromeCanary");
    files.extend(plant_chromium_profile_canaries(&profile_dir)?);

    // 2. Decoy AWS credentials file (RFC-safe fake access key marker, never a real secret)
    let aws_dir = root_dir.join(".aws");
    fs::create_dir_all(&aws_dir).map_err(|e| format!("create aws canary dir: {e}"))?;
    let aws_path = aws_dir.join("credentials");
    write_canary_file(
        &aws_path,
        b"[minuki-canary-decoy]\n\
          # Synthetic Minuki tripwire file -- NOT a real credential.\n\
          aws_access_key_id = AKIA0000MINUKICANARY\n\
          aws_secret_access_key = minuki-canary-decoy-not-a-real-secret-00000000\n",
    )?;
    files.push(CanaryFile {
        kind: CanaryKind::AwsCredentials,
        path: aws_path,
    });

    // 3. Decoy SSH private key file (intentionally invalid decoy payload)
    let ssh_dir = root_dir.join(".ssh");
    fs::create_dir_all(&ssh_dir).map_err(|e| format!("create ssh canary dir: {e}"))?;
    let ssh_path = ssh_dir.join("id_ed25519_minuki_canary");
    write_canary_file(
        &ssh_path,
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n\
          TUlOVUtJLUNBTkFSWS1ERUNPWS1OT1QtQS1SRUFMLVNTSC1LRVkK\n\
          -----END OPENSSH PRIVATE KEY-----\n",
    )?;
    files.push(CanaryFile {
        kind: CanaryKind::SshPrivateKey,
        path: ssh_path,
    });

    // 4. Decoy crypto wallet file
    let wallet_dir = root_dir.join("ElectrumCanary").join("wallets");
    fs::create_dir_all(&wallet_dir).map_err(|e| format!("create wallet canary dir: {e}"))?;
    let wallet_path = wallet_dir.join("default_wallet");
    write_canary_file(
        &wallet_path,
        br#"{"minuki_canary":true,"seed_type":"decoy_not_a_real_wallet","wallet_type":"standard"}"#,
    )?;
    files.push(CanaryFile {
        kind: CanaryKind::CryptoWallet,
        path: wallet_path,
    });

    Ok(CanarySet {
        root_dir: root_dir.to_path_buf(),
        files,
    })
}

fn plant_chromium_profile_canaries(profile_dir: &Path) -> Result<Vec<CanaryFile>, String> {
    fs::create_dir_all(profile_dir)
        .map_err(|e| format!("create browser canary dir {}: {e}", profile_dir.display()))?;
    set_private_dir_perms(profile_dir);

    let login_path = profile_dir.join("Login Data");
    write_canary_file(&login_path, &synthetic_sqlite_page("logins", "https://canary.minuki.invalid/login"))?;

    let cookies_path = profile_dir.join("Cookies");
    write_canary_file(&cookies_path, &synthetic_sqlite_page("cookies", "canary.minuki.invalid"))?;

    Ok(vec![
        CanaryFile {
            kind: CanaryKind::BrowserLoginData,
            path: login_path,
        },
        CanaryFile {
            kind: CanaryKind::BrowserCookies,
            path: cookies_path,
        },
    ])
}

/// Construct a minimal 4096-byte buffer starting with the exact 100-byte SQLite 3 database
/// header (`"SQLite format 3\0"`, page size 4096) and clearly synthetic canary markers so
/// infostealers treat it as a Chromium SQLite store without requiring C `libsqlite3`.
fn synthetic_sqlite_page(table_hint: &str, host_hint: &str) -> Vec<u8> {
    let mut page = vec![0u8; 4096];
    page[0..16].copy_from_slice(b"SQLite format 3\0");
    // Page size = 4096 (0x1000 big-endian)
    page[16] = 0x10;
    page[17] = 0x00;
    // File format write/read versions = 1, 1
    page[18] = 1;
    page[19] = 1;
    // Max/min embedded payload fractions + leaf payload fraction
    page[21] = 64;
    page[22] = 32;
    page[23] = 32;
    // Database size in pages = 1
    page[28..32].copy_from_slice(&1u32.to_be_bytes());
    // Text encoding = UTF-8 (1)
    page[56..60].copy_from_slice(&1u32.to_be_bytes());
    // Leaf table b-tree page header at offset 100
    page[100] = 0x0D;
    let marker = format!(
        "MINUKI-CANARY-DECOY table={table_hint} host={host_hint} not-a-real-credential"
    );
    let bytes = marker.as_bytes();
    let start = 4096 - bytes.len();
    page[start..].copy_from_slice(bytes);
    page
}

fn write_canary_file(path: &Path, content: &[u8]) -> Result<(), String> {
    if !path.exists() {
        fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    set_private_file_perms(path);
    Ok(())
}

fn default_canary_root() -> Option<PathBuf> {
    directories::ProjectDirs::from("tools", "tirion", "minuki")
        .map(|d| d.config_dir().join("canaries"))
}

#[cfg(unix)]
fn set_private_file_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_private_file_perms(_path: &Path) {}

#[cfg(unix)]
fn set_private_dir_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_private_dir_perms(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plants_all_five_canary_files_with_sqlite_magic_and_lookup() {
        let dir = std::env::temp_dir().join(format!("minuki-canary-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let set = plant_canaries_in(&dir).expect("plant canaries");
        assert_eq!(set.files.len(), 5);

        let login = set
            .files
            .iter()
            .find(|f| f.kind == CanaryKind::BrowserLoginData)
            .unwrap();
        let bytes = fs::read(&login.path).unwrap();
        assert_eq!(bytes.len(), 4096);
        assert_eq!(&bytes[0..16], b"SQLite format 3\0");
        assert!(set.find_by_path(&login.path).is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}

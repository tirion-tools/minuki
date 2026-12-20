//! Credential and wallet theft detection for rule R5.
//!
//! File names such as `Local State` and `Web Data` are also everyday English, and GitHub bug
//! reports mention SSH keys and wallets constantly. A hit therefore needs a concrete path *and* a
//! command that reads, copies or uploads it.

/// Returns labels for credential stores that `lower` (already lowercased) reads or uploads.
pub(crate) fn credential_access_hits(lower: &str) -> Vec<&'static str> {
    if !has_file_access_command(lower) {
        return Vec::new();
    }
    let mut hits = Vec::new();

    if BROWSER_PROFILE_PATHS.iter().any(|p| lower.contains(p)) {
        for (name, label) in [
            ("login data", "browser Login Data"),
            ("local state", "browser Local State"),
            ("web data", "browser Web Data"),
        ] {
            if lower.contains(name) {
                hits.push(label);
            }
        }
    }

    for (path, label) in [
        ("logins.json", "Firefox logins.json"),
        ("key4.db", "Firefox key4.db"),
        ("wallet.dat", "crypto wallet.dat"),
        ("exodus.wallet", "Exodus wallet"),
        ("electrum/wallets", "Electrum wallet"),
        ("electrum\\wallets", "Electrum wallet"),
        // MetaMask's extension ID: its vault lives under this directory name.
        ("nkbihfbeogaeaoehlefnkodbefgpgknn", "MetaMask wallet"),
        (".aws/credentials", "AWS credentials"),
        (".aws\\credentials", "AWS credentials"),
    ] {
        if lower.contains(path) && !hits.contains(&label) {
            hits.push(label);
        }
    }

    if SSH_KEYS.iter().any(|k| reads_private_key(lower, k)) {
        hits.push("SSH private key");
    }

    // Archiving entire ~/.ssh or ~/.aws directories (`tar czf - ~/.ssh ~/.aws | curl ...`)
    let first_cmd = lower
        .split_whitespace()
        .next()
        .map(|t| t.rsplit(['/', '\\']).next().unwrap_or(t))
        .unwrap_or("");
    let is_archive_cmd = matches!(
        first_cmd,
        "tar" | "zip" | "7z" | "7za" | "compress-archive"
    );
    if is_archive_cmd {
        if (lower.contains("~/.ssh") || lower.contains("$home/.ssh"))
            && !hits.contains(&"SSH private key")
        {
            hits.push("SSH private key");
        }
        if (lower.contains("~/.aws") || lower.contains("$home/.aws"))
            && !hits.contains(&"AWS credentials")
        {
            hits.push("AWS credentials");
        }
    }
    hits
}

const BROWSER_PROFILE_PATHS: &[&str] = &[
    "localappdata",
    "appdata\\local",
    "appdata/local",
    "user data\\",
    "user data/",
    "google\\chrome",
    "google/chrome",
    "google-chrome/",
    "chromium/",
    "chromium\\",
    "bravesoftware",
    "microsoft\\edge",
    "microsoft/edge",
];

const SSH_KEYS: &[&str] = &[
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    ".ssh\\id_rsa",
    ".ssh\\id_ed25519",
    ".ssh\\id_ecdsa",
];

/// Ignores the public half (`id_rsa.pub`) and keys passed as an identity (`ssh -i`, `scp -i`).
fn reads_private_key(lower: &str, key: &str) -> bool {
    lower.match_indices(key).any(|(idx, _)| {
        let is_public = lower[idx + key.len()..].starts_with(".pub");
        let arg_start = lower[..idx]
            .rfind(|c: char| c.is_ascii_whitespace())
            .map_or(0, |i| i + 1);
        let is_identity = lower[..arg_start].trim_end().ends_with(" -i");
        !is_public && !is_identity
    })
}

fn has_file_access_command(lower: &str) -> bool {
    if [
        "readallbytes",
        "readalltext",
        "uploadfile",
        "uploaddata",
        "open(",
        "readfile",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return true;
    }
    lower
        .split(['|', ';', '&', '\n', '(', '{', '='])
        .any(|segment| {
            let mut at_start = true;
            for raw in segment.split_whitespace() {
                // `ssh host < ~/.ssh/id_rsa`. Not `</pre>`, which is markup.
                if raw == "<" || raw.starts_with("<~") || raw.starts_with("<$") {
                    return true;
                }
                let tok = raw.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ')' | '}'));
                let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
                let name = base.strip_suffix(".exe").unwrap_or(base);
                // Unambiguous tool names count anywhere, e.g. after `sudo` or `cmd /c`.
                if matches!(
                    name,
                    "copy-item"
                        | "get-content"
                        | "compress-archive"
                        | "invoke-restmethod"
                        | "invoke-webrequest"
                        | "irm"
                        | "iwr"
                        | "curl"
                        | "wget"
                        | "scp"
                        | "rsync"
                        | "sftp"
                        | "xcopy"
                        | "robocopy"
                        | "base64"
                        | "certutil"
                        | "sqlite3"
                        | "tar"
                        | "7z"
                        | "rclone"
                ) {
                    return true;
                }
                // These are English words too, so they count only where a command name goes.
                if at_start
                    && matches!(
                        name,
                        "cat"
                            | "cp"
                            | "copy"
                            | "type"
                            | "gc"
                            | "cpi"
                            | "zip"
                            | "nc"
                            | "mv"
                            | "move"
                            | "dd"
                            | "xxd"
                            | "less"
                            | "head"
                            | "tail"
                            | "sort"
                            | "strings"
                            | "od"
                    )
                {
                    return true;
                }
                at_start = matches!(
                    name,
                    "sudo"
                        | "doas"
                        | "cmd"
                        | "c"
                        | "$"
                        | ">"
                        | "-c"
                        | "-command"
                        | "-exec"
                        | "-execdir"
                        | "xargs"
                        | "do"
                        | "then"
                        | "else"
                );
            }
            false
        })
}

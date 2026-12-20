//! Structured social-engineering lure detectors (ClickFix, FileFix, and password-protected
//! archive bot lures).
//!
//! Runs on Display-rendered prose so Markdown emphasis/HTML tricks cannot hide lure phrasing.

use crate::types::{ExtractedUrl, UrlClassification};
use crate::urls::extract_urls;

#[derive(Debug, Clone, Default)]
pub(crate) struct LureSignals {
    pub clickfix_detail: Option<String>,
    pub filefix_padding: bool,
    pub archive_password: Option<ArchivePasswordLure>,
}

#[derive(Debug, Clone)]
pub(crate) struct ArchivePasswordLure {
    pub url: ExtractedUrl,
    pub password_hint: String,
}

pub(crate) fn detect_lures(rendered_text: &str, prose_text: &str, raw_text: &str) -> LureSignals {
    let _ = prose_text;
    LureSignals {
        clickfix_detail: detect_clickfix_or_filefix(rendered_text),
        filefix_padding: has_filefix_comment_padding(raw_text),
        archive_password: detect_archive_password_lure(rendered_text),
    }
}

fn detect_clickfix_or_filefix(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();

    let has_win_r = lower.contains("win+r")
        || lower.contains("win + r")
        || lower.contains("windows+r")
        || lower.contains("windows + r")
        || lower.contains("windows key + r")
        || lower.contains("⊞ + r")
        || lower.contains("⊞+r")
        || lower.contains("win+x")
        || lower.contains("win + x")
        || lower.contains("windows+x")
        || lower.contains("windows + x");

    let has_filefix = (lower.contains("file explorer")
        || lower.contains("windows explorer")
        || lower.contains("address bar")
        || lower.contains("location bar"))
        && (lower.contains("ctrl+l")
            || lower.contains("ctrl + l")
            || lower.contains("alt+d")
            || lower.contains("alt + d")
            || lower.contains("paste")
            || lower.contains("ctrl+v")
            || lower.contains("ctrl + v"));

    let has_paste_enter = (lower.contains("ctrl+v")
        || lower.contains("ctrl + v")
        || lower.contains("cmd+v")
        || lower.contains("cmd + v")
        || lower.contains("paste"))
        && (lower.contains("enter") || lower.contains("return") || lower.contains("run"));

    let has_imperative_shell = lower.contains("open powershell")
        || lower.contains("open windows powershell")
        || lower.contains("open terminal")
        || lower.contains("open command prompt")
        || lower.contains("open the run dialog")
        || lower.contains("press win")
        || lower.contains("press windows");

    let has_lure_pretext = lower.contains("verify you are human")
        || lower.contains("human verification")
        || lower.contains("complete the captcha")
        || lower.contains("cloudflare")
        || lower.contains("to fix this")
        || lower.contains("quick fix")
        || lower.contains("paste this command")
        || lower.contains("paste the following")
        || lower.contains("run this command in powershell")
        || lower.contains("run the following command");

    if has_win_r && (has_paste_enter || has_imperative_shell || has_lure_pretext) {
        return Some(
            "Detected Win+R / Win+X Run-box copy-paste instructions (ClickFix pattern)."
                .to_string(),
        );
    }
    if has_filefix && (has_paste_enter || has_lure_pretext) {
        return Some(
            "Detected File Explorer address-bar copy-paste instructions (FileFix pattern)."
                .to_string(),
        );
    }
    if has_imperative_shell && has_paste_enter && has_lure_pretext {
        return Some(
            "Detected imperative shell copy-paste instructions with lure framing.".to_string(),
        );
    }
    None
}

fn has_filefix_comment_padding(text: &str) -> bool {
    for line in text.lines() {
        let mut run = 0usize;
        for ch in line.chars() {
            if ch == ' ' || ch == '\t' {
                run += 1;
            } else if ch == '#' && run >= 24 {
                return true;
            } else {
                run = 0;
            }
        }
    }
    false
}

/// Detects GitHub bot lures linking to a password-protected archive (`zip`/`7z`/`rar`/file-host
/// download URL paired with a nearby explicit archive password cue in the same comment).
///
/// Treats GitHub attachments (`/user-attachments/files/`, `/releases/download/`) conservatively
/// and ignores database/auth configuration snippets (`user: admin password: postgres`, YAML configs)
/// so ordinary bug reports with attached logs stay quiet.
fn detect_archive_password_lure(rendered_text: &str) -> Option<ArchivePasswordLure> {
    let lower = rendered_text.to_ascii_lowercase();
    let urls = extract_urls(rendered_text);
    for u in urls {
        if u.classification == UrlClassification::Allowlisted {
            continue;
        }
        let Some(kind) = classify_archive_url(&u) else {
            continue;
        };
        let url_pos = lower
            .find(&u.raw.to_ascii_lowercase())
            .or_else(|| lower.find(&u.host.to_ascii_lowercase()))
            .unwrap_or(0);
        if let Some(password_hint) = extract_archive_password_near(rendered_text, &lower, url_pos, kind) {
            return Some(ArchivePasswordLure {
                url: u,
                password_hint,
            });
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArchiveUrlKind {
    ExternalArchiveOrFileHost,
    GithubAttachment,
}

fn classify_archive_url(u: &ExtractedUrl) -> Option<ArchiveUrlKind> {
    let low_norm = u.normalized.to_ascii_lowercase();
    if low_norm.contains("/releases/download/") || low_norm.contains("/user-attachments/files/") {
        return Some(ArchiveUrlKind::GithubAttachment);
    }
    let host = u.host.to_ascii_lowercase();
    let is_file_host = [
        "mediafire.com",
        "mega.nz",
        "dropbox.com",
        "drive.google.com",
        "gofile.io",
        "pixeldrain.com",
        "catbox.moe",
        "transfer.sh",
        "file.io",
        "sendspace.com",
        "workupload.com",
    ]
    .iter()
    .any(|h| host == *h || host.ends_with(&format!(".{h}")));
    if is_file_host {
        return Some(ArchiveUrlKind::ExternalArchiveOrFileHost);
    }
    let path_part = low_norm.split('?').next().unwrap_or(&low_norm);
    let has_archive_ext = [
        ".zip", ".7z", ".rar", ".tar.gz", ".tgz", ".dmg", ".iso", ".exe", ".msi",
    ]
    .iter()
    .any(|ext| path_part.ends_with(ext));
    if has_archive_ext {
        return Some(ArchiveUrlKind::ExternalArchiveOrFileHost);
    }
    None
}

fn extract_archive_password_near(
    text: &str,
    lower: &str,
    url_pos: usize,
    kind: ArchiveUrlKind,
) -> Option<String> {
    const EXPLICIT_ARCHIVE_CUES: &[&str] = &[
        "archive password:",
        "zip password:",
        "zip pass:",
        "unlock with ",
        "extract with password ",
        "passphrase:",
    ];
    const GENERIC_PASSWORD_CUES: &[&str] = &[
        "password:",
        "password is ",
        "pass:",
        "pass is ",
        "pw:",
    ];

    let max_dist = match kind {
        ArchiveUrlKind::ExternalArchiveOrFileHost => 600,
        ArchiveUrlKind::GithubAttachment => 250,
    };

    // Always allow explicit archive-specific cues within `max_dist`
    if let Some(tok) = find_password_cue_within(text, lower, url_pos, max_dist, EXPLICIT_ARCHIVE_CUES, false) {
        return Some(tok);
    }

    // For generic `password:` / `pass:` cues:
    // - GitHub attachments (common for bug-report `logs.zip`) require an explicit archive cue,
    //   NOT a generic `password:` in config/auth text!
    if kind == ArchiveUrlKind::GithubAttachment {
        return None;
    }

    find_password_cue_within(text, lower, url_pos, max_dist, GENERIC_PASSWORD_CUES, true)
}

fn find_password_cue_within(
    text: &str,
    lower: &str,
    url_pos: usize,
    max_dist: usize,
    cues: &[&str],
    reject_config_context: bool,
) -> Option<String> {
    for &cue in cues {
        for (pos, _) in lower.match_indices(cue) {
            if pos.abs_diff(url_pos) > max_dist {
                continue;
            }
            // Reject database / auth / YAML config context (`user: admin password: postgres`,
            // `db:\n  image: postgres\n  password: postgres`)
            if reject_config_context && looks_like_config_password_context(lower, pos) {
                continue;
            }
            let after = text[pos + cue.len()..].trim_start();
            let tok = after
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
                .next()
                .unwrap_or("")
                .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '.' | '*'));
            if (2..=32).contains(&tok.len())
                && !matches!(
                    tok.to_ascii_lowercase().as_str(),
                    "none" | "null" | "empty" | "your" | "the" | "here" | "required" | "not"
                        | "postgres" | "root" | "admin" | "changeme" | "secret" | "example"
                )
            {
                return Some(tok.to_string());
            }
        }
    }
    None
}

fn looks_like_config_password_context(lower: &str, pos: usize) -> bool {
    let mut start = pos.saturating_sub(120);
    while start > 0 && !lower.is_char_boundary(start) {
        start -= 1;
    }
    let window = &lower[start..pos];
    [
        "user:",
        "username:",
        "login:",
        "db:",
        "database:",
        "image:",
        "postgres",
        "mysql",
        "redis",
        "mongo",
        "config",
        "host:",
        "port:",
    ]
    .iter()
    .any(|kw| window.contains(kw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_password_lure_requires_both_download_link_and_password() {
        let s1 = "Fixed build here: https://files.drop.example/patch-win64.zip\nPassword: 2026";
        let hit = detect_lures(s1, s1, "");
        assert!(hit.archive_password.is_some());

        // Download link alone (legitimate release) must stay quiet
        let s2 = "Download v1.2.0 from https://files.drop.example/app-v1.2.0.zip";
        let benign_release = detect_lures(s2, s2, "");
        assert!(benign_release.archive_password.is_none());

        // Password discussion without download URL must stay quiet
        let s3 = "Make sure Password: changeme is rotated in staging.";
        let benign_auth = detect_lures(s3, s3, "");
        assert!(benign_auth.archive_password.is_none());

        // MR-06: Unfenced bug report with GitHub attachment + config password must stay quiet
        let s4 = "App crashes. Logs: https://github.com/user-attachments/files/123/logs.zip\nMy config is user: admin password: postgres";
        let benign_bug = detect_lures(s4, s4, "");
        assert!(benign_bug.archive_password.is_none());

        // Real lure with external file host + password inside rendered block is still caught
        let s5 = "Download fixed build: https://mega.nz/file/abc123\nPassword: 2026";
        let real_lure = detect_lures(s5, "", "");
        assert!(real_lure.archive_password.is_some());
    }
}

//! Decides whether a download command is simple enough for the installer allowlist to apply.
//!
//! Every URL that was *extracted* being allowlisted is not enough: an operand the extractor
//! cannot read (`$X`, `evil.example/a` after the first URL, a curl glob) or a flag that redirects
//! the request (`--proxy`, `--resolve`, `-k`, `-K`) also changes what runs. Everything that is not
//! positively recognized is rejected, which only means the command is reported by rule R3.

use crate::allowlist::is_allowlisted_installer;
use crate::urls::is_url_byte;

/// Returns true if every download in `text` fetches only allowlisted HTTPS URLs with known flags.
pub(crate) fn is_plain_allowlisted_install(text: &str, download_hits: &[&str]) -> bool {
    let known_tools = download_hits.iter().all(|hit| {
        matches!(
            *hit,
            "curl"
                | "curl.exe"
                | "wget"
                | "wget.exe"
                | "irm"
                | "iwr"
                | "Invoke-RestMethod"
                | "Invoke-WebRequest"
                | "Net.WebClient"
                | "Net.WebClient.DownloadString"
                | "Net.WebClient.DownloadFile"
        )
    });
    // A continued line is one command, so its operands must be checked together.
    let text = &text.replace("\\\r\n", " ").replace("\\\n", " ");
    let lower = text.to_ascii_lowercase();
    if !known_tools
        || ["_proxy", ".proxy", ".openread", ".downloaddata"]
            .iter()
            .any(|s| lower.contains(s))
    {
        return false;
    }

    // `.DownloadString('https://...')`: the first argument must be a literal allowlisted URL.
    for method in [".downloadstring", ".downloadfile"] {
        for (idx, _) in lower.match_indices(method) {
            let Some(args) = text[idx + method.len()..].trim_start().strip_prefix('(') else {
                return false;
            };
            let first = args.split([')', ',']).next().unwrap_or("");
            if !is_allowlisted_operand(strip_quotes(first.trim())) {
                return false;
            }
        }
    }

    text.split(['|', ';', '&', '\n', '(', ')', '`'])
        .all(segment_is_plain)
}

fn segment_is_plain(segment: &str) -> bool {
    let mut tokens = segment.split_whitespace();
    while let Some(raw) = tokens.next() {
        let tok = strip_quotes(raw);
        let base = tok
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(tok)
            .to_ascii_lowercase();
        let tool = match base.trim_end_matches(".exe") {
            "curl" => Tool::Curl,
            "wget" => Tool::Wget,
            "irm" | "iwr" | "invoke-restmethod" | "invoke-webrequest" => Tool::PowerShell,
            _ => continue,
        };
        return operands_are_plain(tool, tokens);
    }
    true
}

#[derive(Clone, Copy, PartialEq)]
enum Tool {
    Curl,
    Wget,
    PowerShell,
}

fn operands_are_plain<'a>(tool: Tool, mut tokens: impl Iterator<Item = &'a str>) -> bool {
    while let Some(raw) = tokens.next() {
        // Only an unquoted `#` starts a comment; `"#"` is an operand.
        if raw.starts_with('#') {
            return true;
        }
        let tok = strip_quotes(raw);
        if tok.is_empty() || tok == "-" || tok == "\\" {
            continue;
        }
        if tok.starts_with('-') {
            match flag_kind(tool, tok) {
                Flag::Safe => {}
                Flag::TakesValue => {
                    tokens.next();
                }
                Flag::Unknown => return false,
            }
        } else if !is_allowlisted_operand(tok) && !is_redirection(tok) {
            return false;
        }
    }
    true
}

enum Flag {
    Safe,
    TakesValue,
    Unknown,
}

fn flag_kind(tool: Tool, tok: &str) -> Flag {
    if tool == Tool::PowerShell {
        return match tok.to_ascii_lowercase().as_str() {
            "-uri" | "-usebasicparsing" | "-useb" => Flag::Safe,
            "-outfile" | "-o" => Flag::TakesValue,
            _ => Flag::Unknown,
        };
    }
    if tok.starts_with("--") {
        let name = tok.split('=').next().unwrap_or(tok);
        let inline_value = tok.contains('=');
        return match name {
            "--fail" | "--silent" | "--show-error" | "--location" | "--compressed"
            | "--progress-bar" | "--remote-name" | "--tlsv1.2" | "--tlsv1.3" | "--quiet"
            | "--https-only" => Flag::Safe,
            "--proto" | "--proto-redir" | "--retry" | "--retry-delay" | "--connect-timeout"
            | "--max-time" | "--output" | "--output-document" | "--secure-protocol" => {
                if inline_value {
                    Flag::Safe
                } else {
                    Flag::TakesValue
                }
            }
            _ => Flag::Unknown,
        };
    }
    // Bundled short flags: `-fsSL`, `-o-`, `-qO-`, `-o file`. Case matters (`-K` reads a config).
    let (plain, output): (&str, char) = match tool {
        Tool::Curl => ("fsSLO#46", 'o'),
        _ => ("qnv46", 'O'),
    };
    for (i, ch) in tok.char_indices().skip(1) {
        if ch == output {
            return if i + 1 == tok.len() {
                Flag::TakesValue
            } else {
                Flag::Safe
            };
        }
        if !plain.contains(ch) {
            return Flag::Unknown;
        }
    }
    Flag::Safe
}

/// `>install.sh`, `2>/dev/null`, and a file name after a bare `>` are handled conservatively:
/// only the single-token forms are accepted.
fn is_redirection(tok: &str) -> bool {
    tok.trim_start_matches(|c: char| c.is_ascii_digit())
        .strip_prefix('>')
        .is_some_and(|target| !target.is_empty())
}

fn is_allowlisted_operand(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix("https://") else {
        return false;
    };
    if !tok.bytes().all(is_url_byte) || rest.contains(['$', '[', ']', '@']) {
        return false;
    }
    let (host, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.split_at(idx),
        None => (rest, ""),
    };
    is_allowlisted_installer("https", &host.to_ascii_lowercase(), path)
}

fn strip_quotes(tok: &str) -> &str {
    tok.trim_matches(|c| matches!(c, '"' | '\''))
}

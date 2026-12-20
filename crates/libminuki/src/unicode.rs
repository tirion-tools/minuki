use unicode_normalization::UnicodeNormalization;
use unicode_security::{MixedScript, skeleton};

use crate::types::ObfuscationKind;

#[derive(Debug, Clone)]
pub(crate) struct NormalizedInput {
    pub text: String,
    pub truncated: bool,
    pub signals: Vec<ObfuscationKind>,
}

/// Truncate input safely at a UTF-8 character boundary and strip/record
/// invisible characters, bidirectional overrides, fullwidth/NFKC compatibility ASCII,
/// and mixed-script/keyword-spoofing Unicode confusables (UTS #39 via `unicode-security`).
pub(crate) fn normalize_unicode(input: &str, max_bytes: usize) -> NormalizedInput {
    let (bounded, truncated) = truncate_utf8(input, max_bytes);

    if bounded.is_ascii() {
        return NormalizedInput {
            text: bounded.to_string(),
            truncated,
            signals: Vec::new(),
        };
    }

    let mut signals = Vec::new();
    let mut cleaned = String::with_capacity(bounded.len());
    let mut has_bidi = false;
    let mut has_invisible = false;
    let mut has_fullwidth = false;
    // Invisible characters and LTR/RTL direction marks only indicate obfuscation when wedged
    // between two visible ASCII graphic characters (e.g. `c\u{200B}url`). Emoji ZWJ sequences,
    // Persian ZWNJ, Hebrew RLM, and leading BOMs are ordinary text.
    let mut after_ascii = false;
    let mut pending_hidden: Option<char> = None;

    for ch in bounded.chars() {
        if is_invisible_char(ch) || is_direction_mark(ch) {
            if after_ascii && pending_hidden.is_none() {
                pending_hidden = Some(ch);
            }
            continue;
        }
        if let Some(hidden) = pending_hidden.take().filter(|_| ch.is_ascii_graphic()) {
            if is_direction_mark(hidden) {
                has_bidi = true;
            } else {
                has_invisible = true;
            }
        }
        after_ascii = ch.is_ascii_graphic();

        if is_bidi_control(ch) {
            has_bidi = true;
            continue;
        }
        if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
            let mapped = (ch as u32 - 0xFF01 + 0x21) as u8 as char;
            // Fullwidth letters, digits, and shell operators (`ｃｕｒｌ`, `ｈｔｔｐ`, `｜`) are
            // obfuscation; ordinary CJK prose punctuation (`，`, `：`, `（`, `）`, `！`, `？`, `；`)
            // appears routinely in CJK GitHub issues and must not turn benign text into Critical.
            if mapped.is_ascii_alphanumeric()
                || matches!(mapped, '|' | '/' | '\\' | '$' | '`' | '^' | '<' | '>' | '&')
            {
                cleaned.push(mapped);
                has_fullwidth = true;
                continue;
            }
            cleaned.push(ch);
            continue;
        }
        if ch == '\u{3000}' {
            // Ideographic space is normal CJK whitespace; normalize without flagging obfuscation.
            cleaned.push(' ');
            continue;
        }
        cleaned.push(ch);
    }

    let (cleaned, has_styled) = fold_styled_tokens(&cleaned);
    has_fullwidth |= has_styled;

    if has_bidi {
        signals.push(ObfuscationKind::BidiOverride);
    }
    if has_invisible {
        signals.push(ObfuscationKind::InvisibleUnicode);
    }
    if has_fullwidth {
        signals.push(ObfuscationKind::FullwidthAscii);
    }

    let (normalized, has_homoglyph) = normalize_homoglyph_tokens(&cleaned);
    if has_homoglyph {
        signals.push(ObfuscationKind::Homoglyph);
    }

    NormalizedInput {
        text: normalized,
        truncated,
        signals,
    }
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn is_bidi_control(ch: char) -> bool {
    matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Left-to-right and right-to-left marks used routinely in Hebrew and Arabic prose.
fn is_direction_mark(ch: char) -> bool {
    matches!(ch, '\u{200E}' | '\u{200F}' | '\u{061C}')
}

fn is_invisible_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{2061}'..='\u{2064}'
    )
}

/// Folds styled letters (`𝐜𝐮𝐫𝐥`, `ʰᵗᵗᵖ`) to ASCII, but only in tokens where they disguise a command
/// or a host. Everyday symbols (`…`, `™`, `²`, `№`) and styled prose are left alone: they are not
/// obfuscation, and treating them as such turns an official installer into a Critical finding.
fn fold_styled_tokens(input: &str) -> (String, bool) {
    if input.is_ascii() {
        return (input.to_string(), false);
    }
    let mut out = String::with_capacity(input.len());
    let mut detected = false;
    let mut rest = input;
    while let Some(first) = rest.chars().next() {
        let in_token = is_token_char(first);
        let end = rest
            .find(|c: char| is_token_char(c) != in_token)
            .unwrap_or(rest.len());
        let (token, tail) = rest.split_at(end);
        rest = tail;

        if in_token && !token.is_ascii() {
            let folded: String = token.chars().map(|c| styled_letter(c).unwrap_or(c)).collect();
            if folded != token
                && (is_spoofed_keyword(&folded)
                    || has_inner_dot(&folded)
                    || is_styled_cli_flag(token, &folded))
            {
                detected = true;
                out.push_str(&folded);
                continue;
            }
        }
        out.push_str(token);
    }
    (out, detected)
}

/// The single ASCII letter or digit that `ch` is a styled form of. Excludes `ª` and `º`, which are
/// ordinary letters in Spanish, Portuguese and Italian, and superscript digits.
fn styled_letter(ch: char) -> Option<char> {
    if ch.is_ascii()
        || matches!(
            ch,
            'ª' | 'º' | '¹' | '²' | '³' | '\u{2070}' | '\u{2074}'..='\u{2079}' | '\u{2080}'..='\u{2089}'
        )
    {
        return None;
    }
    let mut folded = ch.nfkc();
    let first = folded.next()?;
    (folded.next().is_none() && first.is_ascii_alphanumeric()).then_some(first)
}

fn is_spoofed_keyword(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    SPOOFED_KEYWORDS.contains(&lower.strip_suffix(".exe").unwrap_or(&lower))
}

/// True for `drop.example`, false for a sentence ending in a full stop.
fn has_inner_dot(token: &str) -> bool {
    token
        .trim_matches('.')
        .split_once('.')
        .is_some_and(|(a, b)| {
            a.ends_with(|c: char| c.is_ascii_alphanumeric())
                && b.starts_with(|c: char| c.is_ascii_alphanumeric())
        })
}

/// Maps a single non-ASCII Unicode confusable character to its ASCII Latin lookalike using
/// Unicode UTS #39 `skeleton` (`unicode-security`), preserving lowercase/uppercase where clear.
fn confusable_to_ascii(ch: char) -> Option<char> {
    if ch.is_ascii() {
        return None;
    }
    let mut buf = [0u8; 4];
    let s = ch.encode_utf8(&mut buf);
    let mut skel = skeleton(s);
    let first = skel.next()?;
    if skel.next().is_some() || !first.is_ascii_alphabetic() {
        return None;
    }
    // UTS #39 maps many 'l'/'I' lookalikes (such as Cyrillic `і`, `І`) to 'l'; map lowercase
    // Cyrillic/Greek dotted-i lookalikes cleanly to 'i' so `іrm` / `іex` unfold as expected.
    let mapped = match ch {
        'і' | 'ї' | 'ι' => 'i',
        'І' | 'Ι' => 'I',
        _ if ch.is_uppercase() => first.to_ascii_uppercase(),
        _ => first.to_ascii_lowercase(),
    };
    Some(mapped)
}

const SPOOFED_KEYWORDS: &[&str] = &[
    "iex",
    "irm",
    "iwr",
    "curl",
    "wget",
    "bash",
    "sh",
    "http",
    "https",
    "mshta",
    "msiexec",
    "cmd",
    "powershell",
    "pwsh",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "rundll32",
    "wscript",
    "cscript",
    "osascript",
    "eval",
    "exec",
    "base64",
];

/// CLI flags commonly abused with Unicode modifier/compatibility letters to evade string rules
/// (e.g. `msiexec.exe -Q /paᶜKᵃGe ...`, `powershell -ᵉⁿᶜ ...`, `regsvr32 /ⁱ:...`).
const SPOOFED_FLAGS: &[&str] = &[
    "package",
    "quiet",
    "passive",
    "qn",
    "qb",
    "qr",
    "ec",
    "en",
    "enc",
    "enco",
    "encod",
    "encode",
    "encoded",
    "encodedcommand",
    "win",
    "windowstyle",
    "ep",
    "executionpolicy",
    "nop",
    "noprofile",
    "urlcache",
    "split",
    "transfer",
    "download",
];

const SPOOFED_WINDOWS_SINGLE_FLAGS: &[&str] = &["i", "a", "j", "x", "q", "c", "k", "e", "w", "s", "u", "n"];

fn is_styled_cli_flag(raw: &str, folded: &str) -> bool {
    let (is_slash, raw_body, folded_body) = if let Some(rb) = raw.strip_prefix('/')
        && let Some(fb) = folded.strip_prefix('/')
    {
        (true, rb, fb)
    } else if let Some(rb) = raw.strip_prefix("--")
        && let Some(fb) = folded.strip_prefix("--")
    {
        (false, rb, fb)
    } else if let Some(rb) = raw.strip_prefix('-')
        && let Some(fb) = folded.strip_prefix('-')
    {
        (false, rb, fb)
    } else {
        return false;
    };

    let flag_part = folded_body.split(':').next().unwrap_or(folded_body);
    if flag_part.is_empty()
        || !flag_part.starts_with(|c: char| c.is_ascii_alphabetic())
        || !flag_part.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }

    let lower = flag_part.to_ascii_lowercase();
    if SPOOFED_FLAGS.contains(&lower.as_str())
        || (is_slash && SPOOFED_WINDOWS_SINGLE_FLAGS.contains(&lower.as_str()))
    {
        return true;
    }

    // Also catch any CLI flag where a styled Unicode letter is interleaved before an ASCII
    // letter (e.g. `/paᶜKᵃGe`, `-qᵘiet`), which distinguishes obfuscation from trailing math
    // superscripts/subscripts like `-xⁿ`.
    let raw_flag = raw_body.split(':').next().unwrap_or(raw_body);
    let mut seen_styled = false;
    for ch in raw_flag.chars() {
        if styled_letter(ch).is_some() {
            seen_styled = true;
        } else if seen_styled && ch.is_ascii_alphabetic() {
            return true;
        }
    }
    false
}

fn is_spoofed_windows_switch(mapped_lower: &str) -> bool {
    let Some(rest) = mapped_lower.strip_prefix('/') else {
        return false;
    };
    let flag_part = rest.split(':').next().unwrap_or(rest);
    SPOOFED_FLAGS.contains(&flag_part) || SPOOFED_WINDOWS_SINGLE_FLAGS.contains(&flag_part)
}

fn is_token_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':' | '/' | '\\')
}

/// Normalize homoglyphs token-by-token using UTS #39 (`unicode-security`) so normal Cyrillic,
/// Greek, or CJK prose is never falsely flagged, while mixed-script tokens (`cуrl`,
/// `syslоg.example`) and exact command-keyword lookalikes are caught and unfolded.
fn normalize_homoglyph_tokens(input: &str) -> (String, bool) {
    if input.is_ascii() {
        return (input.to_string(), false);
    }

    let mut out = String::with_capacity(input.len());
    let mut detected = false;
    let mut chars = input.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        if !is_token_char(ch) {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = start;
        while let Some(&(idx, c)) = chars.peek() {
            if is_token_char(c) {
                end = idx + c.len_utf8();
                chars.next();
            } else {
                break;
            }
        }
        let token = &input[start..end];
        if token.is_ascii() {
            out.push_str(token);
            continue;
        }

        let mut has_ascii_alpha = false;
        let mut has_confusable = false;
        let mut has_non_confusable_non_ascii = false;

        for tc in token.chars() {
            if tc.is_ascii_alphabetic() {
                has_ascii_alpha = true;
            } else if !tc.is_ascii() {
                if confusable_to_ascii(tc).is_some() {
                    has_confusable = true;
                } else {
                    has_non_confusable_non_ascii = true;
                }
            }
        }

        if has_confusable && !has_non_confusable_non_ascii {
            let mapped: String = token
                .chars()
                .map(|c| confusable_to_ascii(c).unwrap_or(c))
                .collect();
            let mapped_lower = mapped.to_ascii_lowercase();
            let is_mixed_script = has_ascii_alpha || !token.is_single_script();
            let is_spoofed_keyword = SPOOFED_KEYWORDS.contains(&mapped_lower.as_str())
                || is_spoofed_windows_switch(&mapped_lower);

            if is_mixed_script || is_spoofed_keyword {
                detected = true;
                out.push_str(&mapped);
                continue;
            }
        }

        out.push_str(token);
    }

    (out, detected)
}

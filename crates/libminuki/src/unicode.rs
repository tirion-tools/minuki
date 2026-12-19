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

    let mut signals = Vec::new();
    let mut cleaned = String::with_capacity(bounded.len());
    let mut has_bidi = false;
    let mut has_invisible = false;
    let mut has_fullwidth = false;

    for ch in bounded.chars() {
        if is_bidi_control(ch) {
            has_bidi = true;
            continue;
        }
        if is_invisible_char(ch) {
            has_invisible = true;
            continue;
        }
        if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
            let mapped = (ch as u32 - 0xFF01 + 0x21) as u8 as char;
            cleaned.push(mapped);
            has_fullwidth = true;
            continue;
        }
        if ch == '\u{3000}' {
            cleaned.push(' ');
            has_fullwidth = true;
            continue;
        }
        // Mathematical alphanumeric / compatibility ASCII spoofing (e.g., `𝐜𝐮𝐫𝐥`, `ʰᵗᵗᵖ`):
        // fold via NFKC only when a non-ASCII char decomposes cleanly to printable ASCII.
        if !ch.is_ascii() {
            let nfkc: String = ch.nfkc().collect();
            if !nfkc.is_empty()
                && nfkc.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
            {
                cleaned.push_str(&nfkc);
                has_fullwidth = true;
                continue;
            }
        }
        cleaned.push(ch);
    }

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
    matches!(
        ch,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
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
    "cmd",
    "powershell",
    "pwsh",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "eval",
    "exec",
    "base64",
];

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
            let is_spoofed_keyword = SPOOFED_KEYWORDS.contains(&mapped_lower.as_str());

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

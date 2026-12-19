use crate::types::ObfuscationKind;

#[derive(Debug, Clone)]
pub(crate) struct NormalizedInput {
    pub text: String,
    pub truncated: bool,
    pub signals: Vec<ObfuscationKind>,
}

/// Truncate input safely at a UTF-8 character boundary and strip/record
/// invisible characters, bidirectional overrides, fullwidth ASCII, and
/// mixed-script/keyword-spoofing Cyrillic & Greek homoglyphs.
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
        // Fullwidth ideographic space -> ASCII space
        if ch == '\u{3000}' {
            cleaned.push(' ');
            has_fullwidth = true;
            continue;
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

/// Maps common Cyrillic/Greek confusable characters to their Latin ASCII lookalikes.
fn confusable_to_ascii(ch: char) -> Option<char> {
    match ch {
        // Cyrillic lowercase
        'а' => Some('a'),
        'с' => Some('c'),
        'ԁ' => Some('d'),
        'е' => Some('e'),
        'ё' => Some('e'),
        'һ' => Some('h'),
        'і' => Some('i'),
        'ї' => Some('i'),
        'ј' => Some('j'),
        'к' => Some('k'),
        'ӏ' => Some('l'),
        'м' => Some('m'),
        'о' => Some('o'),
        'р' => Some('p'),
        'ѕ' => Some('s'),
        'т' => Some('t'),
        'у' => Some('y'),
        'х' => Some('x'),
        'ѵ' => Some('v'),
        // Cyrillic uppercase
        'А' => Some('A'),
        'В' => Some('B'),
        'С' => Some('C'),
        'Е' => Some('E'),
        'Н' => Some('H'),
        'І' => Some('I'),
        'Ј' => Some('J'),
        'К' => Some('K'),
        'М' => Some('M'),
        'О' => Some('O'),
        'Р' => Some('P'),
        'Ѕ' => Some('S'),
        'Т' => Some('T'),
        'Х' => Some('X'),
        'Ү' => Some('Y'),
        // Greek lowercase
        'α' => Some('a'),
        'ε' => Some('e'),
        'ι' => Some('i'),
        'κ' => Some('k'),
        'ν' => Some('v'),
        'ο' => Some('o'),
        'ρ' => Some('p'),
        'ς' => Some('c'),
        'τ' => Some('t'),
        'υ' => Some('u'),
        'χ' => Some('x'),
        // Greek uppercase
        'Α' => Some('A'),
        'Β' => Some('B'),
        'Ε' => Some('E'),
        'Ζ' => Some('Z'),
        'Η' => Some('H'),
        'Ι' => Some('I'),
        'Κ' => Some('K'),
        'Μ' => Some('M'),
        'Ν' => Some('N'),
        'Ο' => Some('O'),
        'Ρ' => Some('P'),
        'Τ' => Some('T'),
        'Υ' => Some('Y'),
        'Χ' => Some('X'),
        _ => None,
    }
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

/// Normalize homoglyphs token-by-token so normal Cyrillic/Greek prose is not
/// falsely flagged, while mixed-script tokens (e.g. `cуrl`, `syslоg.example`)
/// and exact command-keyword lookalikes are caught and normalized.
fn normalize_homoglyph_tokens(input: &str) -> (String, bool) {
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

        if has_confusable {
            let mapped: String = token
                .chars()
                .map(|tc| confusable_to_ascii(tc).unwrap_or(tc))
                .collect();
            let lower = mapped.to_ascii_lowercase();
            let is_keyword = SPOOFED_KEYWORDS.contains(&lower.as_str());
            let is_mixed_script = has_ascii_alpha || (token.contains('.') && !has_non_confusable_non_ascii);

            if is_mixed_script || is_keyword {
                detected = true;
                out.push_str(&mapped);
            } else {
                out.push_str(token);
            }
        } else {
            out.push_str(token);
        }
    }

    (out, detected)
}

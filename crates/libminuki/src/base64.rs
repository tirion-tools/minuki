use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, Engine};

/// Decodes what real shells decode. GNU `base64 -d` and .NET ignore unused bits in the last
/// character, but the crate's stock engines reject them, so changing that one character would hide
/// a payload that still runs.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Bounded Base64 decoder supporting standard and URL-safe alphabets via the `base64` crate.
/// Returns `None` on invalid characters, excessive length, or too-short inputs.
pub(crate) fn decode_base64(input: &str, max_decoded_bytes: usize) -> Option<Vec<u8>> {
    // Strip ASCII whitespace and validate padding before decoding; reject oversized inputs early.
    let mut cleaned = Vec::with_capacity(input.len().min(max_decoded_bytes * 2));
    let mut padding = 0usize;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return None;
        }
        // Accept the URL-safe alphabet by mapping it to the standard one.
        cleaned.push(match b {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        });
        if (cleaned.len() * 3) / 4 > max_decoded_bytes {
            return None;
        }
    }

    if cleaned.len() < 4 || cleaned.len() % 4 == 1 {
        return None;
    }

    let decoded = LENIENT.decode(&cleaned).ok()?;

    if decoded.len() > max_decoded_bytes {
        return None;
    }
    Some(decoded)
}

/// Decode Base64 as UTF-16LE (PowerShell `-EncodedCommand` standard).
pub(crate) fn decode_utf16le_base64(input: &str, max_decoded_bytes: usize) -> Option<String> {
    let bytes = decode_base64(input, max_decoded_bytes)?;
    if bytes.len() < 4 || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    let trimmed = s.trim_matches('\0');
    if trimmed.len() >= 3 && is_mostly_printable(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Decode Base64 as UTF-8.
pub(crate) fn decode_utf8_base64(input: &str, max_decoded_bytes: usize) -> Option<String> {
    let bytes = decode_base64(input, max_decoded_bytes)?;
    if bytes.len() < 3 {
        return None;
    }
    let s = String::from_utf8(bytes).ok()?;
    let trimmed = s.trim_matches('\0');
    if trimmed.len() >= 3 && is_mostly_printable(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Decode Base64 trying UTF-16LE first (when `prefer_utf16le`) then UTF-8.
pub(crate) fn decode_text_base64(
    input: &str,
    max_decoded_bytes: usize,
    prefer_utf16le: bool,
) -> Option<String> {
    if prefer_utf16le {
        decode_utf16le_base64(input, max_decoded_bytes)
            .or_else(|| decode_utf8_base64(input, max_decoded_bytes))
    } else {
        decode_utf8_base64(input, max_decoded_bytes)
            .or_else(|| decode_utf16le_base64(input, max_decoded_bytes))
    }
}

fn is_mostly_printable(s: &str) -> bool {
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|&c| {
            c.is_ascii_graphic()
                || c == ' '
                || c == '\t'
                || c == '\n'
                || c == '\r'
                || (!c.is_ascii() && !c.is_control())
        })
        .count();
    printable * 100 >= total * 85
}

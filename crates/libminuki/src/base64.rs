/// Pure-Rust bounded Base64 decoder supporting standard and URL-safe alphabets.
/// Returns `None` on invalid characters, excessive length, or too-short inputs.
pub(crate) fn decode_base64(input: &str, max_decoded_bytes: usize) -> Option<Vec<u8>> {
    // Collect non-whitespace ASCII bytes and validate alphabet.
    let mut vals: Vec<u8> = Vec::with_capacity(input.len().min(max_decoded_bytes * 2));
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
            // Non-padding character after '='
            return None;
        }
        let v = decode_b64_byte(b)?;
        vals.push(v);
        if (vals.len() * 3) / 4 > max_decoded_bytes {
            return None;
        }
    }

    if vals.len() < 4 || vals.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        let c = vals[i + 2];
        let d = vals[i + 3];
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }

    match vals.len() - i {
        2 => {
            let a = vals[i];
            let b = vals[i + 1];
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = vals[i];
            let b = vals[i + 1];
            let c = vals[i + 2];
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => {}
    }

    if out.len() > max_decoded_bytes {
        return None;
    }
    Some(out)
}

fn decode_b64_byte(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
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

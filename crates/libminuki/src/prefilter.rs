//! Zero-allocation, single-pass fast prefilter for document inspection.
//!
//! Ordinary prose comments and emails that contain no command primitives, download tools,
//! interpreters, LOLBins, obfuscation markers, ClickFix/FileFix framing, credential-store
//! targets, or suspicious Unicode skip full Markdown/HTML parsing and deobfuscation.

use crate::types::DOCUMENT_MAX_INPUT_BYTES;

/// Returns `true` if `input` may contain a command lure, obfuscated payload, ClickFix/FileFix
/// framing, credential-theft command, suspicious Unicode, or exceeds `DOCUMENT_MAX_INPUT_BYTES`.
///
/// Designed as a zero-allocation, O(n) single-pass gate so high-throughput callers (such as email
/// ingestion) can skip allocating a [`crate::Report`] on ordinary prose while staying 100% in sync
/// with `libminuki`'s ruleset.
pub fn may_contain_command_lure(input: &str) -> bool {
    if input.len() > DOCUMENT_MAX_INPUT_BYTES {
        return true;
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut has_non_ascii = false;
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b >= 0x80 {
            has_non_ascii = true;
            i += 1;
            continue;
        }

        match b {
            // Unambiguous shell / PowerShell / cmd obfuscation & pipeline operators
            b'|' | b'`' | b'^' => return true,

            // UNC paths (`\\host\share`), backslash line continuations (`cu\\\nrl`),
            // backslash intra-word escapes (`b\ash`), or Windows paths (`\.ssh\`, `AppData\Local`)
            b'\\' => {
                if i + 1 < len {
                    let next = bytes[i + 1];
                    if next == b'\\'
                        || next == b'\n'
                        || next == b'\r'
                        || next.is_ascii_alphabetic()
                        || next == b'.'
                    {
                        return true;
                    }
                }
            }

            // Shell variable / command substitution / ANSI-C quote / `$IFS` / `$@` / `$*` / positional split (`c$9url`)
            b'$' => {
                if i + 1 < len {
                    let next = bytes[i + 1];
                    if matches!(next, b'(' | b'{' | b'\'' | b'@' | b'*')
                        || (i + 3 < len && bytes[i + 1..i + 4].eq_ignore_ascii_case(b"ifs"))
                        || (next.is_ascii_digit()
                            && ((i > 0 && bytes[i - 1].is_ascii_alphabetic())
                                || (i + 2 < len && bytes[i + 2].is_ascii_alphabetic())))
                    {
                        return true;
                    }
                }
            }

            // Process substitution `<(`, here-string `<<<`, stdin redirect `<~` / `<$`,
            // or HTML `<pre>` blocks (which can hide split inline tags like `<span>cu</span>rl`).
            b'<' => {
                if i + 1 < len {
                    let next = bytes[i + 1];
                    if matches!(next, b'(' | b'~' | b'$')
                        || (i + 2 < len && next == b'<' && bytes[i + 2] == b'<')
                        || (starts_with_ignore_ascii_case(&bytes[i + 1..], b"pre")
                            && i + 4 < len
                            && matches!(bytes[i + 4], b'>' | b' ' | b'\t' | b'\n' | b'\r'))
                    {
                        return true;
                    }
                }
            }

            // Double-quote / single-quote empty-quote shell splitting (`""`, `''`),
            // string concatenation (`"i"+"ex"`, `'ht'+'tp'`), or single-letter split (`c'u'rl`)
            b'"' | b'\'' => {
                if i + 1 < len && bytes[i + 1] == b {
                    return true;
                }
                if quote_concat_ahead(bytes, i, b) {
                    return true;
                }
                if i > 0
                    && i + 3 < len
                    && bytes[i - 1].is_ascii_alphabetic()
                    && bytes[i + 1].is_ascii_alphabetic()
                    && bytes[i + 2] == b
                    && bytes[i + 3].is_ascii_alphabetic()
                {
                    return true;
                }
            }

            // PowerShell `[char]`, `[System.Text.Encoding]::`, `::Reverse`, cmd `%var:~0,1%`
            b':' => {
                if i + 1 < len && matches!(bytes[i + 1], b':' | b'~') {
                    return true;
                }
            }

            // PowerShell `[char]` cast or `[ScriptBlock]`
            b'[' => {
                if starts_with_ignore_ascii_case(&bytes[i + 1..], b"char")
                    || starts_with_ignore_ascii_case(&bytes[i + 1..], b"scriptblock")
                    || starts_with_ignore_ascii_case(&bytes[i + 1..], b"system.")
                    || starts_with_ignore_ascii_case(&bytes[i + 1..], b"convert")
                    || starts_with_ignore_ascii_case(&bytes[i + 1..], b"text.encoding")
                {
                    return true;
                }
            }

            // PowerShell `-f` format placeholders `{0}` or Bash brace expansion `{curl,-s,...}`
            b'{' => {
                if i + 1 < len && bytes[i + 1].is_ascii_digit() {
                    return true;
                }
                if brace_expansion_ahead(bytes, i) {
                    return true;
                }
            }

            // PowerShell call operator `&("i"+"ex")` / `& (Get-Command ...)`
            // or HTML entity evasion (`&vert;`, `&#124;`, `&#x7c;`)
            b'&' => {
                if i + 1 < len
                    && (bytes[i + 1] == b'#'
                        || starts_with_ignore_ascii_case(&bytes[i + 1..], b"vert;"))
                {
                    return true;
                }
                let mut j = i + 1;
                while j < len && bytes[j] == b' ' {
                    j += 1;
                }
                if j < len && matches!(bytes[j], b'(' | b'"' | b'\'') {
                    return true;
                }
            }

            // Globbed binary paths (`/???/c?rl`, `i?m`, `*i*e*x`)
            b'?' => {
                let prev_glob = i > 0
                    && (bytes[i - 1].is_ascii_alphabetic()
                        || matches!(bytes[i - 1], b'/' | b'?'));
                let next_glob = i + 1 < len
                    && (bytes[i + 1].is_ascii_alphabetic()
                        || matches!(bytes[i + 1], b'/' | b'?'));
                if prev_glob && next_glob {
                    return true;
                }
            }

            // Wildcard PowerShell lookup (`*i*e*x`, `*voke-ex`) or Markdown mid-word bold split (`**cu**rl`, `c**u**rl`)
            b'*' => {
                if i + 1 < len
                    && bytes[i + 1].is_ascii_alphabetic()
                    && i + 2 < len
                    && bytes[i + 2] == b'*'
                {
                    return true;
                }
                if i + 1 < len && bytes[i + 1] == b'*' && markdown_bold_word_split(bytes, i) {
                    return true;
                }
            }

            // ClickFix / FileFix keyboard shortcuts (`Win+R`, `Win + R`, `Ctrl+V`, `Ctrl+L`, `Alt+D`, `Cmd+V`)
            b'+' => {
                if shortcut_around_plus(bytes, i) {
                    return true;
                }
            }

            // Switch / flag markers (`-f `, `-enc`, `-ec `, `-e `, `-join`, `-replace`, `-urlcache`, `-transfer`, `-q=txt`)
            b'-' => {
                if (i == 0 || bytes[i - 1].is_ascii_whitespace()) && flag_marker_ahead(&bytes[i + 1..])
                {
                    return true;
                }
            }

            // Path / Windows switch markers (`/dev/tcp/`, `/urlcache`, `/transfer`, `/i:`, `.ssh/`)
            b'/' => {
                if slash_marker_ahead(&bytes[i + 1..]) {
                    return true;
                }
            }

            // Method / executable / credential file extensions (`.replace(`, `.urlopen(`, `.exe`, `.ps1`, `.ssh/`, ...)
            b'.' => {
                if dot_marker_ahead(&bytes[i + 1..]) {
                    return true;
                }
            }

            // ASCII word tokens: scan full `[A-Za-z0-9_-]` word in-place without allocating
            b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                i += 1;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'_'))
                {
                    i += 1;
                }
                if is_trigger_word(&bytes[start..i]) {
                    return true;
                }
                continue;
            }

            _ => {}
        }

        i += 1;
    }

    has_non_ascii && has_suspicious_unicode(input)
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    haystack.len() >= needle_lower.len()
        && haystack[..needle_lower.len()].eq_ignore_ascii_case(needle_lower)
}

/// Detects `"..." + "..."` or `'...' + '...'` string-concatenation assembly.
fn quote_concat_ahead(bytes: &[u8], i: usize, quote: u8) -> bool {
    let len = bytes.len();
    let mut j = i + 1;
    while j < len && bytes[j] == b' ' {
        j += 1;
    }
    if j >= len || bytes[j] != b'+' {
        return false;
    }
    j += 1;
    while j < len && bytes[j] == b' ' {
        j += 1;
    }
    j < len && (bytes[j] == quote || bytes[j] == b'"' || bytes[j] == b'\'')
}

/// Detects Bash brace expansion like `{curl,-s,...}` or `{bash,}` within a short span.
fn brace_expansion_ahead(bytes: &[u8], i: usize) -> bool {
    let len = bytes.len();
    if i + 2 >= len || !(bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'/') {
        return false;
    }
    let end = (i + 32).min(len);
    for &b in &bytes[i + 2..end] {
        if b == b',' {
            return true;
        }
        if b == b'}' || b == b'\n' || b == b' ' {
            return false;
        }
    }
    false
}

/// Detects `Win+R`, `Win + R`, `Windows+R`, `Win+X`, `Ctrl+V`, `Ctrl+L`, `Alt+D`, `Cmd+V`.
fn shortcut_around_plus(bytes: &[u8], plus: usize) -> bool {
    let len = bytes.len();
    let mut r = plus + 1;
    while r < len && bytes[r] == b' ' {
        r += 1;
    }
    if r >= len || !matches!(bytes[r].to_ascii_lowercase(), b'r' | b'x' | b'v' | b'l' | b'd') {
        return false;
    }
    if r + 1 < len && bytes[r + 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut l_end = plus;
    while l_end > 0 && bytes[l_end - 1] == b' ' {
        l_end -= 1;
    }
    let mut l_start = l_end;
    while l_start > 0 && bytes[l_start - 1].is_ascii_alphabetic() {
        l_start -= 1;
    }
    let left = &bytes[l_start..l_end];
    left.eq_ignore_ascii_case(b"win")
        || left.eq_ignore_ascii_case(b"windows")
        || left.eq_ignore_ascii_case(b"key")
        || left.eq_ignore_ascii_case(b"ctrl")
        || left.eq_ignore_ascii_case(b"alt")
        || left.eq_ignore_ascii_case(b"cmd")
}

fn flag_marker_ahead(rest: &[u8]) -> bool {
    starts_with_ignore_ascii_case(rest, b"f ")
        || starts_with_ignore_ascii_case(rest, b"e ")
        || starts_with_ignore_ascii_case(rest, b"ec ")
        || starts_with_ignore_ascii_case(rest, b"enc")
        || starts_with_ignore_ascii_case(rest, b"join")
        || starts_with_ignore_ascii_case(rest, b"replace")
        || starts_with_ignore_ascii_case(rest, b"urlcache")
        || starts_with_ignore_ascii_case(rest, b"transfer")
        || starts_with_ignore_ascii_case(rest, b"q=txt")
        || starts_with_ignore_ascii_case(rest, b"i:http")
}

fn slash_marker_ahead(rest: &[u8]) -> bool {
    starts_with_ignore_ascii_case(rest, b"dev/tcp/")
        || starts_with_ignore_ascii_case(rest, b"dev/udp/")
        || starts_with_ignore_ascii_case(rest, b"urlcache")
        || starts_with_ignore_ascii_case(rest, b"transfer")
        || starts_with_ignore_ascii_case(rest, b"i:")
        || starts_with_ignore_ascii_case(rest, b"c\"")
        || starts_with_ignore_ascii_case(rest, b"c'")
        || starts_with_ignore_ascii_case(rest, b"k\"")
        || starts_with_ignore_ascii_case(rest, b"k'")
}

fn dot_marker_ahead(rest: &[u8]) -> bool {
    starts_with_ignore_ascii_case(rest, b"replace(")
        || starts_with_ignore_ascii_case(rest, b"urlopen(")
        || starts_with_ignore_ascii_case(rest, b"get(")
        || starts_with_ignore_ascii_case(rest, b"ssh/")
        || starts_with_ignore_ascii_case(rest, b"aws/")
        || starts_with_ignore_ascii_case(rest, b"exe")
        || starts_with_ignore_ascii_case(rest, b"bat")
        || starts_with_ignore_ascii_case(rest, b"cmd")
        || starts_with_ignore_ascii_case(rest, b"ps1")
        || starts_with_ignore_ascii_case(rest, b"vbs")
        || starts_with_ignore_ascii_case(rest, b"msi")
        || starts_with_ignore_ascii_case(rest, b"dat")
        || starts_with_ignore_ascii_case(rest, b"wallet")
        || starts_with_ignore_ascii_case(rest, b"db")
        || starts_with_ignore_ascii_case(rest, b"json")
}

/// Zero-allocation case-insensitive match for command, LOLBin, obfuscation, ClickFix, and R5 words.
fn is_trigger_word(word: &[u8]) -> bool {
    let n = word.len();
    if !(2..=34).contains(&n) {
        return false;
    }
    let mut buf = [0u8; 34];
    for (dst, &src) in buf[..n].iter_mut().zip(word) {
        *dst = src.to_ascii_lowercase();
    }
    matches!(
        &buf[..n],
        // Download / fetch primitives & network tools
        b"curl"
            | b"wget"
            | b"irm"
            | b"iwr"
            | b"aria2c"
            | b"axel"
            | b"lwp-download"
            | b"certutil"
            | b"bitsadmin"
            | b"finger"
            | b"nslookup"
            | b"invoke-restmethod"
            | b"invoke-webrequest"
            | b"start-bitstransfer"
            | b"downloadstring"
            | b"downloadfile"
            | b"downloaddata"
            | b"webclient"
            | b"resolve-dnsname"
            | b"file_get_contents"
            | b"open-uri"
            | b"openssl"
            | b"s_client"
            | b"nc"
            | b"ncat"
            | b"netcat"
            | b"socat"
            // Execution / interpreters / LOLBins / PowerShell & shell primitives
            | b"powershell"
            | b"pwsh"
            | b"iex"
            | b"invoke-expression"
            | b"icm"
            | b"invoke-command"
            | b"mshta"
            | b"msiexec"
            | b"regsvr32"
            | b"rundll32"
            | b"wscript"
            | b"cscript"
            | b"forfiles"
            | b"pcalua"
            | b"hh"
            | b"conhost"
            | b"osascript"
            | b"cmd"
            | b"bash"
            | b"sh"
            | b"zsh"
            | b"dash"
            | b"ksh"
            | b"python"
            | b"python2"
            | b"python3"
            | b"perl"
            | b"ruby"
            | b"node"
            | b"php"
            | b"chmod"
            | b"xattr"
            | b"spctl"
            | b"xxd"
            | b"scriptblock"
            | b"frombase64string"
            | b"frombase64"
            | b"base64"
            | b"add-mppreference"
            | b"set-mppreference"
            | b"set-executionpolicy"
            | b"windefend"
            | b"disablerealtimemonitoring"
            | b"amsiinitfailed"
            | b"amsiutils"
            | b"get-command"
            | b"gcm"
            | b"get-alias"
            | b"gal"
            | b"set-alias"
            | b"sal"
            | b"start-process"
            | b"explorer"
            | b"wt"
            | b"eval"
            | b"exec"
            | b"quarantine"
            | b"amsi"
            | b"defender"
            // ClickFix / FileFix / R4 social-engineering framing
            | b"terminal"
            | b"captcha"
            | b"cloudflare"
            | b"clipboard"
            // Credential & wallet theft targets (R5)
            | b"localappdata"
            | b"appdata"
            | b"bravesoftware"
            | b"logins"
            | b"key4"
            | b"wallet"
            | b"exodus"
            | b"electrum"
            | b"nkbihfbeogaeaoehlefnkodbefgpgknn"
            | b"id_rsa"
            | b"id_ed25519"
            | b"id_ecdsa"
            | b"readallbytes"
            | b"readalltext"
            | b"uploadfile"
            | b"uploaddata"
            | b"copy-item"
            | b"get-content"
            | b"compress-archive"
    )
}

/// Detects Markdown mid-word bold splits like `**cu**rl` or `c**u**rl` while ignoring normal
/// bold phrases like `**Important:**` or `**release notes**`.
fn markdown_bold_word_split(bytes: &[u8], i: usize) -> bool {
    let len = bytes.len();
    // Mid-word `c**u**rl`: letter immediately before `**` and letter immediately after `**`
    if i > 0 && bytes[i - 1].is_ascii_alphabetic() && i + 2 < len && bytes[i + 2].is_ascii_alphabetic() {
        return true;
    }
    // Opening `**cu**rl`: 1..=12 ASCII letters inside `**...**` immediately glued to a trailing letter
    if i + 2 >= len || !bytes[i + 2].is_ascii_alphabetic() {
        return false;
    }
    let mut j = i + 2;
    let limit = (i + 15).min(len);
    while j < limit && bytes[j].is_ascii_alphabetic() {
        j += 1;
    }
    j + 2 < len && bytes[j] == b'*' && bytes[j + 1] == b'*' && bytes[j + 2].is_ascii_alphabetic()
}

#[inline]
fn is_confusable_script(ch: char) -> bool {
    matches!(
        ch,
        '\u{0370}'..='\u{03FF}'
            | '\u{0400}'..='\u{04FF}'
            | '\u{0530}'..='\u{058F}'
            | '\u{13A0}'..='\u{13FF}'
    )
}

fn has_suspicious_unicode(text: &str) -> bool {
    let mut prev_ascii_alpha = false;
    let mut prev_confusable = false;
    for ch in text.chars() {
        if matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{229E}'
                | '\u{FEFF}'
                | '\u{FF01}'..='\u{FF5E}'
                | '\u{02B0}'..='\u{02FF}'
                | '\u{1D2C}'..='\u{1D6A}'
                | '\u{2071}'
                | '\u{207F}'
                | '\u{2460}'..='\u{24FF}'
                | '\u{1D400}'..='\u{1D7FF}'
        ) {
            return true;
        }
        if ('\u{2100}'..='\u{214F}').contains(&ch) && !matches!(ch, '\u{2116}' | '\u{2122}') {
            return true;
        }
        let ascii_alpha = ch.is_ascii_alphabetic();
        let confusable = is_confusable_script(ch);
        if (ascii_alpha && prev_confusable) || (confusable && prev_ascii_alpha) {
            return true;
        }
        prev_ascii_alpha = ascii_alpha;
        prev_confusable = confusable;
    }
    false
}

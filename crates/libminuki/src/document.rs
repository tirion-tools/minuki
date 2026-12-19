//! Markdown and HTML document snippet extraction powered by `pulldown-cmark` (GFM) and
//! `html5gum` (WHATWG HTML5 tokenizer with full named/numeric entity decoding).
//!
//! All passes run in linear time and `#![forbid(unsafe_code)]`.

use std::borrow::Cow;
use std::collections::HashSet;

use html5gum::{Token, Tokenizer};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

/// Extract fenced/indented code blocks, inline code spans, HTML `<pre>`/`<code>` blocks,
/// rendered Markdown lines (stripping bold/italic/lists/blockquotes), and raw command-looking
/// lines (preserving PowerShell intra-word backtick evasion outside fences).
pub(crate) fn extract_document_snippets(text: &str) -> Vec<String> {
    let mut snippets = SnippetSet::default();

    extract_markdown_snippets(text, &mut snippets);

    if text.contains(['<', '&']) {
        extract_html_snippets(text, &mut snippets);
    }

    extract_raw_command_lines(text, &mut snippets);

    snippets.ordered
}

/// Pass 1: CommonMark / GFM extraction via `pulldown-cmark`.
/// Handles fenced and indented code blocks, inline code spans, nested blockquotes/lists,
/// and emphasis-split text (`**c**url`, `__i__ex`, `*sh*`).
fn extract_markdown_snippets(text: &str, snippets: &mut SnippetSet) {
    let opts = Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TABLES | Options::ENABLE_TASKLISTS;
    let parser = Parser::new_ext(text, opts);

    let mut in_code_block = false;
    let mut code_buf = String::new();
    let mut line_buf = String::new();

    for event in parser {
        match event {
            Event::Start(Tag::CodeBlock(_)) => {
                flush_rendered_line(&mut line_buf, snippets);
                in_code_block = true;
                code_buf.clear();
            }
            Event::End(TagEnd::CodeBlock) => {
                let block = code_buf.trim();
                if !block.is_empty() {
                    snippets.push(block);
                }
                code_buf.clear();
                in_code_block = false;
            }
            Event::Code(span) => {
                let trimmed = span.trim();
                if trimmed.len() >= 6 {
                    snippets.push(trimmed);
                }
                line_buf.push_str(&span);
            }
            Event::Text(t) => {
                if in_code_block {
                    code_buf.push_str(&t);
                } else {
                    line_buf.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if in_code_block {
                    code_buf.push('\n');
                } else {
                    flush_rendered_line(&mut line_buf, snippets);
                }
            }
            Event::End(
                TagEnd::Paragraph
                | TagEnd::Item
                | TagEnd::BlockQuote(_)
                | TagEnd::Heading(_)
                | TagEnd::TableCell
                | TagEnd::TableRow,
            ) => {
                flush_rendered_line(&mut line_buf, snippets);
            }
            _ => {}
        }
    }
    if in_code_block {
        let block = code_buf.trim();
        if !block.is_empty() {
            snippets.push(block);
        }
    }
    flush_rendered_line(&mut line_buf, snippets);
}

fn flush_rendered_line(line_buf: &mut String, snippets: &mut SnippetSet) {
    if line_buf.is_empty() {
        return;
    }
    for sub in line_buf.lines() {
        let cleaned = strip_markdown_line_prefix(sub.trim());
        if cleaned.len() >= 8 {
            push_command_line_or_labeled(cleaned, snippets);
        } else if !snippets.ordered.is_empty() && is_short_exec_line(cleaned) {
            snippets.push(cleaned);
        }
    }
    line_buf.clear();
}

/// Pass 2: WHATWG HTML5 tokenization via `html5gum` (`#![forbid(unsafe_code)]`, 0 deps).
/// Extracts `<pre>` and `<code>` blocks (including unclosed ones through EOF), strips split
/// inline tags (`<span>`, `<b>`, `<!--...-->`), and decodes all HTML5 named & numeric entities
/// (`&vert;`, `&#0000000000124;`, `&Tab;`, etc.) while leaving Bash `<(` untouched.
fn extract_html_snippets(text: &str, snippets: &mut SnippetSet) {
    let mut pre_depth = 0usize;
    let mut pre_buf = String::new();
    let mut decoded_text = String::with_capacity(text.len());

    for Ok(token) in Tokenizer::new(text) {
        match token {
            Token::StartTag(tag) => {
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if matches!(name.as_str(), "pre" | "code") {
                    if pre_depth == 0 {
                        pre_buf.clear();
                    }
                    pre_depth += 1;
                    decoded_text.push('\n');
                } else if matches!(name.as_str(), "br" | "p" | "div" | "li" | "tr") {
                    if pre_depth > 0 {
                        pre_buf.push('\n');
                    }
                    decoded_text.push('\n');
                }
            }
            Token::EndTag(tag) => {
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if matches!(name.as_str(), "pre" | "code") && pre_depth > 0 {
                    pre_depth -= 1;
                    if pre_depth == 0 {
                        let trimmed = pre_buf.trim();
                        if trimmed.len() >= 6 {
                            snippets.push(trimmed);
                        }
                        pre_buf.clear();
                    }
                    decoded_text.push('\n');
                } else if matches!(name.as_str(), "br" | "p" | "div" | "li" | "tr") {
                    if pre_depth > 0 {
                        pre_buf.push('\n');
                    }
                    decoded_text.push('\n');
                }
            }
            Token::String(bytes) => {
                let s = String::from_utf8_lossy(&bytes);
                if pre_depth > 0 {
                    pre_buf.push_str(&s);
                }
                decoded_text.push_str(&s);
            }
            Token::Comment(_)
            | Token::Doctype(_)
            | Token::Error(_)
            | Token::ProcessingInstruction(_) => {}
        }
    }

    // Flush unclosed `<pre>` / `<code>` through EOF (matches GitHub's rendering).
    if pre_depth > 0 {
        let trimmed = pre_buf.trim();
        if trimmed.len() >= 6 {
            snippets.push(trimmed);
        }
    }

    // Probe standalone HTML-decoded lines (handles `Run this: c<span>u</span>rl ...` outside <pre>).
    for line in decoded_text.lines() {
        let cleaned = strip_markdown_line_prefix(line.trim());
        if cleaned.len() >= 8 {
            push_command_line_or_labeled(cleaned, snippets);
        }
    }
}

/// Pass 3: Raw non-fenced line probe. Preserves intra-word PowerShell backtick evasion outside
/// fences (e.g. `> i\`e\`x (i\`r\`m "htt\`p://...")`) that CommonMark would otherwise split as
/// inline code spans.
fn extract_raw_command_lines(text: &str, snippets: &mut SnippetSet) {
    let mut inside_fence = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            inside_fence = !inside_fence;
            continue;
        }
        if inside_fence || t.len() < 3 {
            continue;
        }
        let cleaned = strip_markdown_line_prefix(t);
        if cleaned.len() >= 8 {
            push_command_line_or_labeled(cleaned, snippets);
        } else if !snippets.ordered.is_empty() && is_short_exec_line(cleaned) {
            snippets.push(cleaned);
        }
    }
}

/// Recognizes short plain-text second-step execution lines (`bash a`, `sh a.sh`, `./a`,
/// `.\a.exe`, `python3 a.py`, `source a`, `start a.exe`) so two-step commands written outside
/// a code block are still handed to `CrossBlockTracker`.
fn is_short_exec_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < 3 || trimmed.len() > 160 {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let rest_count = parts.count();
    if rest_count > 3 {
        return false;
    }
    let stripped = strip_line_escapes(first);
    let low = stripped.as_ref();
    if rest_count == 0 {
        return low.starts_with("./")
            || low.starts_with(".\\")
            || low.starts_with("~/")
            || low.ends_with(".exe")
            || low.ends_with(".bat")
            || low.ends_with(".cmd")
            || low.ends_with(".ps1")
            || low.ends_with(".vbs")
            || low.ends_with(".msi");
    }
    let head = low.rsplit(['/', '\\']).next().unwrap_or(low);
    let head = head.strip_suffix(".exe").unwrap_or(head);
    matches!(
        head,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "source"
            | "."
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "php"
            | "powershell"
            | "pwsh"
            | "start"
            | "start-process"
            | "open"
            | "sudo"
            | "doas"
            | "chmod"
    )
}

/// Insertion-ordered set of snippets with constant-time duplicate checks.
#[derive(Default)]
struct SnippetSet {
    ordered: Vec<String>,
    seen: HashSet<String>,
}

impl SnippetSet {
    fn push(&mut self, snippet: &str) {
        if self.seen.insert(snippet.to_string()) {
            self.ordered.push(snippet.to_string());
        }
    }
}

fn push_command_line_or_labeled(cleaned: &str, snippets: &mut SnippetSet) {
    if let Some((label, after_colon)) = cleaned.split_once(':') {
        if after_colon.starts_with(char::is_whitespace) {
            let after = after_colon.trim();
            if label.len() <= 28
                && !label.contains('/')
                && !label.contains('\\')
                && after.len() >= 8
                && line_looks_like_command(after)
            {
                snippets.push(after);
                return;
            }
        }
    }
    if line_looks_like_command(cleaned)
        || (!snippets.ordered.is_empty() && is_short_exec_line(cleaned))
    {
        snippets.push(cleaned);
    }
}

/// Strip leading Markdown blockquotes (`>`), list markers (`-`, `*`, `+`, `1.`, `1)`),
/// and common shell prompt prefixes (`$ `, `PS> `) from a line.
fn strip_markdown_line_prefix(mut line: &str) -> &str {
    loop {
        line = line.trim_start();
        if let Some(rest) = line.strip_prefix('>') {
            line = rest;
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .or_else(|| line.strip_prefix("+ "))
            .or_else(|| line.strip_prefix("$ "))
        {
            line = rest;
            continue;
        }
        if let Some(rest) = line.strip_prefix("PS> ").or_else(|| line.strip_prefix("ps> ")) {
            line = rest;
            continue;
        }
        // Ordered list marker like `1. ` or `12) `
        let digits = line.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && digits <= 4 && line.len() > digits + 1 {
            let after_digits = &line[digits..];
            if let Some(rest) = after_digits
                .strip_prefix(". ")
                .or_else(|| after_digits.strip_prefix(") "))
            {
                line = rest;
                continue;
            }
        }
        break;
    }
    line.trim()
}

/// Strips shell/PowerShell intra-word escape splits (`` ` ``, `^`, `""`, `''`, `\alpha`,
/// `$@`, `$*`, `$9`) and lowercases ASCII without allocating when the line is already clean
/// lowercase ASCII (the 99% prose fast path).
fn strip_line_escapes(line: &str) -> Cow<'_, str> {
    let bytes = line.as_bytes();
    let needs_work = bytes.iter().any(|&b| {
        b.is_ascii_uppercase() || matches!(b, b'`' | b'^' | b'"' | b'\'' | b'\\' | b'$')
    });
    if !needs_work {
        return Cow::Borrowed(line);
    }

    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let len = bytes.len();
    while i < len {
        let b = bytes[i];
        if b < 0x80 {
            if b == b'`' || b == b'^' {
                i += 1;
                continue;
            }
            if i + 1 < len
                && ((b == b'"' && bytes[i + 1] == b'"') || (b == b'\'' && bytes[i + 1] == b'\''))
            {
                i += 2;
                continue;
            }
            if b == b'\\' && i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
                i += 1;
                continue;
            }
            if b == b'$' && i + 1 < len && matches!(bytes[i + 1], b'@' | b'*' | b'0'..=b'9') {
                i += 2;
                continue;
            }
            out.push(b.to_ascii_lowercase() as char);
            i += 1;
        } else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Cow::Owned(out)
}

/// Lightweight probe used only to decide whether a non-fenced Markdown line should be handed
/// to the full `run_command_inspection` pipeline.
fn line_looks_like_command(line: &str) -> bool {
    let probe = strip_line_escapes(line);

    // `/bin/bash -c ...` is probed as `bash -c ...`
    let l = probe.trim();
    let first_end = l.find(char::is_whitespace).unwrap_or(l.len());
    let l = match l[..first_end].rfind('/') {
        Some(slash) if l.starts_with('/') => &l[slash + 1..],
        _ => l,
    };
    l.starts_with("iex ")
        || l.starts_with("iex(")
        || l.starts_with("&(")
        || l.starts_with("& (")
        || l.starts_with("{curl,")
        || l.starts_with("{wget,")
        || l.starts_with("irm ")
        || l.starts_with("iwr ")
        || l.starts_with("powershell")
        || l.starts_with("pwsh")
        || l.starts_with("curl ")
        || l.starts_with("curl$")
        || l.starts_with("wget ")
        || l.starts_with("aria2c ")
        || l.starts_with("axel ")
        || l.starts_with("lwp-download ")
        || l.starts_with("mshta ")
        || l.starts_with("msiexec")
        || l.starts_with("certutil ")
        || l.starts_with("bitsadmin ")
        || l.starts_with("regsvr32 ")
        || l.starts_with("finger ")
        || l.starts_with("nslookup ")
        || l.starts_with("conhost")
        || l.starts_with("osascript ")
        || l.starts_with("openssl s_client")
        || l.starts_with("nc ")
        || l.starts_with("ncat ")
        || l.starts_with("netcat ")
        || l.starts_with("socat ")
        || l.starts_with("cmd ")
        || l.starts_with("echo ")
        || l.starts_with("sudo ")
        || l.starts_with("doas ")
        || l.starts_with("nohup ")
        || l.starts_with("node -e")
        || l.starts_with("c?rl ")
        || l.starts_with("c??l ")
        || ((l.starts_with("bash ")
            || l.starts_with("sh ")
            || l.starts_with("zsh ")
            || l.starts_with("python ")
            || l.starts_with("python3 "))
            && (l.contains(" -c")
                || l.contains("<(")
                || l.contains("curl")
                || l.contains("wget")
                || l.contains("exec(")
                || l.contains("http")))
        || l.contains("iex (")
        || l.contains("iex(")
        || l.contains("&(\"")
        || l.contains("&('")
        || l.contains("& (get-command")
        || l.contains("invoke-expression")
        || l.contains("invoke-restmethod")
        || l.contains("invoke-webrequest")
        || l.contains("scriptblock]::create")
        || l.contains("resolve-dnsname")
        || l.contains("com.apple.quarantine")
        || l.contains("frombase64string")
        || l.contains("downloadstring")
        || l.contains("downloadfile")
        || l.contains("add-mppreference")
        || l.contains("mshta ")
        || l.contains("msiexec ")
        || l.contains("certutil ")
        || l.contains("/dev/tcp/")
        || l.contains("/dev/udp/")
        || l.contains("<<<")
        || l.contains("| xxd")
        || l.contains("| sh")
        || l.contains("| bash")
        || l.contains("| zsh")
        || l.contains("|& ")
        || l.contains("| iex")
        || l.contains("-encodedcommand")
        || l.contains("-enc ")
}

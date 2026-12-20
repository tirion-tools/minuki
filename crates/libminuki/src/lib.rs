#![forbid(unsafe_code)]

//! `libminuki` — Offline, static command behavior engine and ClickFix / download-and-execute
//! detector built on `tree-sitter` CST parsing and effect/dataflow analysis.
//!
//! Zero network calls, zero process execution, bounded memory and CPU.

mod allowlist;
mod base64;
mod credentials;
mod decide;
mod display;
mod engine;
mod ir;
mod lower;
mod lures;
mod parse;
mod types;
mod unicode;
mod urls;

pub use types::{
    DEFAULT_MAX_DECODED_B64_BYTES, DEFAULT_MAX_EXPANDED_BYTES, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_ROUNDS, DOCUMENT_MAX_INPUT_BYTES, ExtractedUrl, Finding, HARD_MAX_INPUT_BYTES,
    InspectConfig, ObfuscationKind, Report, RuleId, Severity, Uncertainty, UrlClassification,
    Verdict,
};
pub use allowlist::is_refused_allowlist_entry;
pub use urls::{defang_host, defang_url};

/// Sound post-Display quick check: returns `false` only when Stage 1 Display rendering
/// (CommonMark, HTML5, and Unicode unfolding) confirms the input is ordinary prose with no
/// command, URL, or lure markers.
pub fn may_contain_command_lure(input: &str) -> bool {
    !display::display_document(input, DOCUMENT_MAX_INPUT_BYTES).is_plain_prose()
}

/// Statically inspect a raw command or clipboard string using default safe bounds.
pub fn inspect(input: &str) -> Report {
    engine::run_behavior_engine(input, &InspectConfig::default())
}

/// Statically inspect a Markdown comment, issue body, or email body (rendering CommonMark/HTML5
/// first, then lowering commands into a linked behavior graph and evaluating lure framing).
pub fn inspect_document(input: &str) -> Report {
    engine::run_behavior_engine(input, &InspectConfig::document())
}

/// Statically inspect input with custom resource bounds or mode configuration.
pub fn inspect_with_config(input: &str, config: &InspectConfig) -> Report {
    engine::run_behavior_engine(input, config)
}

/// Language hint inferred from Markdown code-fence info strings during Stage 1 Display rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentLang {
    Unknown,
    Bash,
    PowerShell,
    Cmd,
    JavaScript,
}

/// A rendered segment produced by Stage 1 Display (CommonMark, HTML5, and Unicode unfolding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSegment {
    pub text: String,
    pub lang: SegmentLang,
    pub is_code_block: bool,
}

/// Extract display-rendered code blocks, inline code spans, and command lines from a document.
pub fn extract_document_snippets(input: &str) -> Vec<String> {
    display::display_document(input, DOCUMENT_MAX_INPUT_BYTES)
        .segments
        .into_iter()
        .map(|s| s.text)
        .collect()
}

/// Extract Stage 1 Display-rendered segments with language hints using `config` mode and bounds.
pub fn extract_rendered_segments(input: &str, config: &InspectConfig) -> Vec<RenderedSegment> {
    let cap = config.max_input_bytes.clamp(64, HARD_MAX_INPUT_BYTES);
    let doc = if config.document_mode {
        display::display_document(input, cap)
    } else {
        display::display_command(input, cap)
    };
    if doc.is_plain_prose() {
        return Vec::new();
    }
    doc.segments
        .into_iter()
        .map(|s| RenderedSegment {
            text: s.text,
            lang: match s.lang_hint {
                display::LangHint::Unknown => SegmentLang::Unknown,
                display::LangHint::Bash => SegmentLang::Bash,
                display::LangHint::PowerShell => SegmentLang::PowerShell,
                display::LangHint::Cmd => SegmentLang::Cmd,
                display::LangHint::JavaScript => SegmentLang::JavaScript,
            },
            is_code_block: matches!(
                s.kind,
                display::SegmentKind::CodeBlock | display::SegmentKind::HtmlPre
            ),
        })
        .collect()
}

/// Parse, normalize, and classify a single URL using `libminuki`'s built-in allowlist plus
/// `config.extra_allowlist` (handling decimal/hex IPs, path traversal, and refused bare shared hosts).
pub fn classify_url_with_config(raw: &str, config: &InspectConfig) -> Option<ExtractedUrl> {
    let mut found = urls::extract_urls(raw);
    if !config.extra_allowlist.is_empty() {
        allowlist::apply_extra_allowlist_to_urls(&mut found, &config.extra_allowlist);
    }
    found.into_iter().next()
}

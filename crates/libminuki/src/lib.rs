#![forbid(unsafe_code)]

//! `libminuki` — Pure-Rust, offline, static command deobfuscator and
//! ClickFix / download-and-execute detector.
//!
//! Zero network calls, zero process execution, bounded memory and CPU.

mod allowlist;
mod base64;
mod chain;
mod credentials;
mod deobfuscate;
mod document;
mod installer;
mod prefilter;
mod rules;
mod types;
mod unicode;
mod urls;

pub use prefilter::may_contain_command_lure;
pub use types::{
    DEFAULT_MAX_DECODED_B64_BYTES, DEFAULT_MAX_EXPANDED_BYTES, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_ROUNDS, DOCUMENT_MAX_INPUT_BYTES, ExtractedUrl, Finding, HARD_MAX_INPUT_BYTES, InspectConfig,
    ObfuscationKind, Report, RuleId, Severity, UrlClassification,
};
pub use urls::{defang_host, defang_url};

/// Statically inspect a raw command or clipboard string using default safe bounds.
pub fn inspect(input: &str) -> Report {
    rules::run_inspection(input, &InspectConfig::default())
}

/// Statically inspect a Markdown comment, issue body, or email body (extracting code
/// blocks, inline code spans, and evaluating ClickFix lure framing in surrounding prose).
pub fn inspect_document(input: &str) -> Report {
    rules::run_inspection(input, &InspectConfig::document())
}

/// Statically inspect input with custom resource bounds or mode configuration.
pub fn inspect_with_config(input: &str, config: &InspectConfig) -> Report {
    rules::run_inspection(input, config)
}

/// Extract Markdown/HTML code blocks, inline code spans, and command-looking lines from a
/// document using the same GFM + WHATWG HTML5 extractor used by [`inspect_document`].
pub fn extract_document_snippets(input: &str) -> Vec<String> {
    let (bounded, _) = unicode::truncate_utf8(input, DOCUMENT_MAX_INPUT_BYTES);
    document::extract_document_snippets(bounded)
}

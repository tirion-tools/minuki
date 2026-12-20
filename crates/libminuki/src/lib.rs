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

/// Extract display-rendered code blocks, inline code spans, and command lines from a document.
pub fn extract_document_snippets(input: &str) -> Vec<String> {
    display::display_document(input, DOCUMENT_MAX_INPUT_BYTES)
        .segments
        .into_iter()
        .map(|s| s.text)
        .collect()
}

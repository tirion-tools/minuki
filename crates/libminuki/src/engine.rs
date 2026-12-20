//! Orchestrator for the 5-stage behavior engine:
//! `Display -> Parse -> Static Eval -> Describe (BehaviorGraph) -> Decide`.

use crate::decide::decide;
use crate::display::{display_command, display_document};
use crate::ir::BehaviorGraph;
use crate::lower::{EvalEnv, lower_segment};
use crate::lures::detect_lures;
use crate::types::{InspectConfig, Report, Severity, Verdict};

pub(crate) fn run_behavior_engine(input: &str, raw_cfg: &InspectConfig) -> Report {
    let cfg = raw_cfg.clamped();
    let doc = if cfg.document_mode {
        display_document(input, cfg.max_input_bytes)
    } else {
        display_command(input, cfg.max_input_bytes)
    };

    // Sound post-Display fast prose exit: only triggers AFTER Markdown/HTML rendering and
    // Unicode normalization, and NEVER skips when input was truncated.
    if cfg.document_mode && !doc.truncated && doc.is_plain_prose() {
        return Report {
            verdict: Verdict::Clean,
            severity: Severity::Info,
            summary: "No linked download-and-execute behavior detected.".to_string(),
            original: input.to_string(),
            deobfuscated: input.to_string(),
            decoded_payloads: Vec::new(),
            extracted_urls: Vec::new(),
            obfuscations: Vec::new(),
            findings: Vec::new(),
            uncertainties: Vec::new(),
            rounds: 0,
            truncated: false,
        };
    }

    let lures = detect_lures(&doc.rendered_text, &doc.prose_text, &doc.normalized_raw);
    let mut env = EvalEnv::default();
    env.extra_allowlist = cfg.extra_allowlist.clone();
    let mut graph = BehaviorGraph::default();
    if !doc.unicode_signals.is_empty() && !doc.rendered_text.is_empty() {
        graph.unfolded_snippets.push(doc.rendered_text.clone());
    }

    for seg in &doc.segments {
        lower_segment(seg, &mut env, &mut graph);
    }

    graph.apply_extra_allowlist(&cfg.extra_allowlist);

    decide(
        input,
        graph,
        &lures,
        &doc.unicode_signals,
        doc.truncated,
    )
}

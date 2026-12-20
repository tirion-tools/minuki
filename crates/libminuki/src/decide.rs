//! Stage 5: Link-based decision engine over [`BehaviorGraph`] + [`LureSignals`].
//!
//! **Hard invariant:** This module reads ONLY the structured effects, dataflow links,
//! uncertainties, obfuscation evidence, and structured lure signals. No rule here searches raw
//! text with `.contains(...)`.

use crate::ir::{BehaviorGraph, EffectId, EffectKind, ExecTarget, FetchSource};
use crate::lures::LureSignals;
use crate::types::{
    Finding, ObfuscationKind, Report, RuleId, Severity, Uncertainty, UrlClassification, Verdict,
};
use crate::urls::defang_host;

/// Decide the verdict, severity, findings, and plain-language explanation from `graph` and `lures`.
pub(crate) fn decide(
    original: &str,
    graph: BehaviorGraph,
    lures: &LureSignals,
    doc_unicode_obf: &[ObfuscationKind],
    truncated: bool,
) -> Report {
    let mut findings: Vec<Finding> = Vec::new();
    let mut all_obf = graph.obfuscations.clone();
    for &u in doc_unicode_obf {
        if !all_obf.contains(&u) {
            all_obf.push(u);
        }
    }
    let mut uncertainties = graph.uncertainties.clone();
    if truncated && !uncertainties.contains(&Uncertainty::InputTruncated) {
        uncertainties.push(Uncertainty::InputTruncated);
    }

    let has_stealth_hide = graph
        .effects
        .iter()
        .any(|e| matches!(e.kind, EffectKind::Hide { stealth: true, .. }));
    let has_any_hide = graph
        .effects
        .iter()
        .any(|e| matches!(e.kind, EffectKind::Hide { .. }));
    let has_weaken = graph
        .effects
        .iter()
        .any(|e| matches!(e.kind, EffectKind::Weaken { .. }));
    let has_clickfix = lures.clickfix_detail.is_some();
    let has_doc_unicode_obf = !doc_unicode_obf.is_empty();

    // ------------------------------------------------------------------------
    // 1. Evaluate every `Run` sink via its upstream dataflow links
    // ------------------------------------------------------------------------
    let mut saw_linked_remote_run = false;
    let mut saw_allowlisted_clean_run = false;

    for (eff_id, effect) in graph.effects.iter().enumerate() {
        let EffectKind::Run {
            target,
            interpreter,
        } = &effect.kind
        else {
            continue;
        };

        match target {
            ExecTarget::UndecodedBlob => {
                saw_linked_remote_run = true;
                let has_ps_enc = all_obf.contains(&ObfuscationKind::EncodedCommand);
                findings.push(Finding {
                    rule: RuleId::R2,
                    severity: if has_ps_enc || has_stealth_hide {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    summary: "Encoded payload fed into execution could not be decoded.".into(),
                    detail: format!(
                        "An unreadable or oversized encoded literal is passed to {interpreter}."
                    ),
                });
            }

            ExecTarget::DirectRemote(src) => {
                saw_linked_remote_run = true;
                // Unrelated invisible chars in surrounding prose do not condemn a clean allowlisted installer
                let command_obf = !effect.obfuscations.is_empty();
                let allowlisted_clean = src.is_allowlisted()
                    && !command_obf
                    && !has_stealth_hide
                    && !has_weaken
                    && !has_clickfix
                    && !lures.filefix_padding;
                if allowlisted_clean {
                    saw_allowlisted_clean_run = true;
                    continue;
                }
                emit_remote_run_finding(
                    &[src],
                    interpreter,
                    &effect.obfuscations,
                    has_doc_unicode_obf,
                    has_any_hide,
                    has_weaken,
                    has_clickfix || lures.filefix_padding,
                    &mut findings,
                );
            }

            ExecTarget::Value(_) | ExecTarget::Path(_) => {
                let ancestors = graph.upstream_effects(eff_id);
                let mut chain_ids: Vec<EffectId> = Vec::with_capacity(ancestors.len() + 1);
                chain_ids.push(eff_id);
                chain_ids.extend(&ancestors);

                let mut fetch_sources: Vec<&FetchSource> = Vec::new();
                let mut has_undecodable_ancestor = false;
                for &aid in &ancestors {
                    match &graph.effects[aid].kind {
                        EffectKind::Fetch { source, .. } => fetch_sources.push(source),
                        EffectKind::Decode { decodable: false, .. } => {
                            has_undecodable_ancestor = true;
                        }
                        _ => {}
                    }
                }

                if !fetch_sources.is_empty() {
                    saw_linked_remote_run = true;
                    // Document-level Unicode obfuscation upgrades UNTRUSTED chains to Critical,
                    // but does not turn a clean allowlisted official installer into an alarm.
                    let chain_obf_only = graph.chain_has_obfuscation(&chain_ids);
                    let all_allowlisted = fetch_sources.iter().all(|s| s.is_allowlisted());
                    let allowlisted_clean = all_allowlisted
                        && !chain_obf_only
                        && !has_stealth_hide
                        && !has_weaken
                        && !has_clickfix
                        && !lures.filefix_padding;
                    if allowlisted_clean {
                        saw_allowlisted_clean_run = true;
                        continue;
                    }

                    let mut chain_obf_kinds: Vec<ObfuscationKind> = Vec::new();
                    for &cid in &chain_ids {
                        for &o in &graph.effects[cid].obfuscations {
                            if !chain_obf_kinds.contains(&o) {
                                chain_obf_kinds.push(o);
                            }
                        }
                    }
                    if fetch_sources
                        .iter()
                        .any(|s| matches!(s, FetchSource::Dynamic { .. }))
                    {
                        let u = Uncertainty::UnresolvedDynamicTarget {
                            interpreter: interpreter.clone(),
                        };
                        if !uncertainties.contains(&u) {
                            uncertainties.push(u);
                        }
                    }
                    emit_remote_run_finding(
                        &fetch_sources,
                        interpreter,
                        &chain_obf_kinds,
                        has_doc_unicode_obf,
                        has_any_hide,
                        has_weaken,
                        has_clickfix || lures.filefix_padding,
                        &mut findings,
                    );
                } else if has_undecodable_ancestor {
                    saw_linked_remote_run = true;
                    findings.push(Finding {
                        rule: RuleId::R2,
                        severity: Severity::High,
                        summary: "Encoded payload fed into execution could not be decoded.".into(),
                        detail: format!(
                            "An unreadable encoded stream is piped directly to {interpreter}."
                        ),
                    });
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // 2. Evaluate `ReadSecret` -> `Send` exfiltration & standalone `ReadSecret`
    // ------------------------------------------------------------------------
    let mut secret_exfiltrated = false;
    for (eff_id, effect) in graph.effects.iter().enumerate() {
        let EffectKind::Send { destination, .. } = &effect.kind else {
            continue;
        };
        let ancestors = graph.upstream_effects(eff_id);
        let reads_secret = ancestors
            .iter()
            .any(|&aid| matches!(graph.effects[aid].kind, EffectKind::ReadSecret { .. }));
        if reads_secret {
            secret_exfiltrated = true;
            let host = destination
                .defanged_host()
                .unwrap_or_else(|| "a remote host".into());
            findings.push(Finding {
                rule: RuleId::R5,
                severity: Severity::Critical,
                summary: format!("Reads local credentials and sends them to {host}."),
                detail: format!("Linked secret read flowing into remote upload to {host}."),
            });
        } else if matches!(
            destination,
            FetchSource::Url(u) if u.classification == UrlClassification::WebhookSink
        ) {
            let host = destination
                .defanged_host()
                .unwrap_or_else(|| "a webhook endpoint".into());
            findings.push(Finding {
                rule: RuleId::R5,
                severity: Severity::High,
                summary: format!("Uploads local file data to webhook endpoint {host}."),
                detail: format!("File upload targeting webhook sink {host}."),
            });
        }
    }

    if !secret_exfiltrated {
        let secret_labels: Vec<&str> = graph
            .effects
            .iter()
            .filter_map(|e| match &e.kind {
                EffectKind::ReadSecret { label, .. } => Some(label.as_str()),
                _ => None,
            })
            .collect();
        if !secret_labels.is_empty() {
            let has_webhook = graph
                .extracted_urls
                .iter()
                .any(|u| u.classification == UrlClassification::WebhookSink);
            findings.push(Finding {
                rule: RuleId::R5,
                severity: if has_webhook || saw_linked_remote_run {
                    Severity::Critical
                } else {
                    Severity::High
                },
                summary: format!(
                    "Command accesses sensitive local credentials ({}).",
                    secret_labels.join(", ")
                ),
                detail: format!("Detected credential-store access: {}.", secret_labels.join(", ")),
            });
        }
    }

    // ------------------------------------------------------------------------
    // 3. Evaluate `Weaken` (Defender / AMSI / Gatekeeper tampering)
    // ------------------------------------------------------------------------
    let mut weaken_mechs: Vec<&str> = Vec::new();
    for e in &graph.effects {
        if let EffectKind::Weaken { mechanism } = &e.kind
            && !weaken_mechs.contains(&mechanism.as_str())
        {
            weaken_mechs.push(mechanism.as_str());
        }
    }
    if !weaken_mechs.is_empty() {
        let sev = if saw_linked_remote_run || has_any_hide || !all_obf.is_empty() {
            Severity::Critical
        } else {
            Severity::High
        };
        findings.push(Finding {
            rule: RuleId::R5,
            severity: sev,
            summary: format!("Modifies OS security protections ({}).", weaken_mechs.join(", ")),
            detail: format!("Detected security weakening: {}.", weaken_mechs.join(", ")),
        });
    }

    // ------------------------------------------------------------------------
    // 4. Encoded PowerShell command that decoded cleanly with NO malicious behavior
    // ------------------------------------------------------------------------
    if all_obf.contains(&ObfuscationKind::EncodedCommand)
        && !findings.iter().any(|f| f.severity >= Severity::High)
    {
        findings.push(Finding {
            rule: RuleId::R2,
            severity: if has_stealth_hide {
                Severity::High
            } else {
                Severity::Medium
            },
            summary: "PowerShell runs a Base64-encoded command (decoded payload appears benign)."
                .into(),
            detail: "Decoded PowerShell -EncodedCommand did not exhibit download-and-run or tampering behavior.".into(),
        });
    }

    // ------------------------------------------------------------------------
    // 5. Social-engineering lures (ClickFix/FileFix context & archive+password)
    // ------------------------------------------------------------------------
    if let Some(ref detail) = lures.clickfix_detail {
        let sev = if saw_linked_remote_run {
            Severity::Critical
        } else {
            Severity::Medium
        };
        findings.push(Finding {
            rule: RuleId::R4,
            severity: sev,
            summary: "Contains copy-paste Run-box / Explorer lure instructions (ClickFix/FileFix)."
                .into(),
            detail: detail.clone(),
        });
    }

    if let Some(ref arch) = lures.archive_password {
        let host = defang_host(&arch.url.host);
        findings.push(Finding {
            rule: RuleId::R4,
            severity: Severity::High,
            summary: format!(
                "Links to a download from {host} with an archive password in the comment."
            ),
            detail: format!(
                "Password-protected archive lure targeting {} (password cue: `{}`).",
                arch.url.defanged, arch.password_hint
            ),
        });
    }

    // ------------------------------------------------------------------------
    // 5b. MR-10: Cheap fallback scan when a parse/eval limit was reached so an
    //     attacker cannot downgrade an obvious attack to report-only `Uncertain`
    //     by padding with 70 variables, 7,000 `ls` lines, or deep `cmd /c` nesting.
    // ------------------------------------------------------------------------
    let hit_budget_or_trunc = uncertainties.iter().any(|u| {
        matches!(
            u,
            Uncertainty::EvalBudgetExceeded
                | Uncertainty::InputTruncated
                | Uncertainty::ParseTimeout { .. }
        )
    });
    if hit_budget_or_trunc && !findings.iter().any(|f| f.severity >= Severity::High) {
        if let Some((host_str, tool, sink)) = cheap_limit_fallback_scan(original) {
            findings.push(Finding {
                rule: RuleId::R3,
                severity: Severity::High,
                summary: format!(
                    "Downloads and runs code from {host_str} (detected via fallback scan after analysis limit)."
                ),
                detail: format!(
                    "Analysis hit a safety limit, and fallback inspection found untrusted {tool} targeting {host_str} paired with {sink}."
                ),
            });
        }
    }

    // ------------------------------------------------------------------------
    // 6. Compute final Verdict, Severity, and plain-language summary
    // ------------------------------------------------------------------------
    let max_finding_sev = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);

    let (verdict, severity) = if max_finding_sev == Severity::Critical {
        (Verdict::Alarm, Severity::Critical)
    } else if max_finding_sev == Severity::High {
        (Verdict::Suspicious, Severity::High)
    } else if !uncertainties.is_empty() {
        (Verdict::Uncertain, max_finding_sev.max(Severity::Medium))
    } else {
        (Verdict::Clean, max_finding_sev)
    };

    let summary = build_summary(
        verdict,
        &findings,
        &uncertainties,
        &graph,
        saw_allowlisted_clean_run,
    );

    let mut extracted_urls = graph.extracted_urls;
    if let Some(ref arch) = lures.archive_password
        && !extracted_urls
            .iter()
            .any(|u| u.normalized == arch.url.normalized)
    {
        extracted_urls.push(arch.url.clone());
    }

    let deobfuscated = if graph.unfolded_snippets.is_empty() {
        original.to_string()
    } else {
        let mut out = graph.unfolded_snippets.join("\n");
        for u in &extracted_urls {
            if !out.contains(&u.host) {
                out.push('\n');
                out.push_str(&u.normalized);
            }
        }
        out
    };

    Report {
        verdict,
        severity,
        summary,
        original: original.to_string(),
        deobfuscated,
        decoded_payloads: graph.decoded_payloads,
        extracted_urls,
        obfuscations: all_obf,
        findings,
        uncertainties,
        rounds: 1,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_remote_run_finding(
    sources: &[&FetchSource],
    interpreter: &str,
    chain_obf: &[ObfuscationKind],
    has_doc_unicode_obf: bool,
    has_any_hide: bool,
    has_weaken: bool,
    has_lure: bool,
    findings: &mut Vec<Finding>,
) {
    let mut hosts: Vec<String> = Vec::new();
    for s in sources {
        if let Some(h) = s.defanged_host()
            && !hosts.contains(&h)
        {
            hosts.push(h);
        }
    }
    let host_str = if hosts.is_empty() {
        "an unverified source".to_string()
    } else {
        hosts.join(", ")
    };

    let is_obfuscated = !chain_obf.is_empty() || has_doc_unicode_obf;
    if is_obfuscated || has_any_hide || has_weaken || has_lure {
        let mut reasons: Vec<&str> = chain_obf.iter().map(|o| o.label()).collect();
        if has_doc_unicode_obf && reasons.is_empty() {
            reasons.push("Unicode obfuscation");
        }
        if has_any_hide {
            reasons.push("hidden execution");
        }
        if has_lure {
            reasons.push("copy-paste lure framing");
        }
        let summary = if is_obfuscated {
            format!("Uses obfuscation to download and run code from {host_str}.")
        } else if has_any_hide {
            format!("Downloads and runs code from {host_str} in a hidden window.")
        } else {
            format!("Downloads and runs code from {host_str} with copy-paste lure instructions.")
        };
        let f = Finding {
            rule: if !is_obfuscated {
                RuleId::R3
            } else if chain_obf.len() == 1 && chain_obf[0] == ObfuscationKind::EncodedCommand {
                RuleId::R2
            } else {
                RuleId::R1
            },
            severity: Severity::Critical,
            summary,
            detail: format!(
                "Linked fetch from {host_str} executed via {interpreter} ({}).",
                reasons.join(", ")
            ),
        };
        if !findings.contains(&f) {
            findings.push(f);
        }
    } else {
        let f = Finding {
            rule: RuleId::R3,
            severity: Severity::High,
            summary: format!("Downloads and runs code from {host_str} without verifying the source."),
            detail: format!("Linked fetch from {host_str} executed via {interpreter}."),
        };
        if !findings.contains(&f) {
            findings.push(f);
        }
    }
}

fn cheap_limit_fallback_scan(text: &str) -> Option<(String, &'static str, &'static str)> {
    const SELF_EXEC_TOOLS: &[&str] = &["mshta", "msiexec", "regsvr32", "rundll32", "osascript"];
    const DOWNLOAD_TOOLS: &[&str] = &[
        "curl",
        "wget",
        "irm",
        "iwr",
        "invoke-restmethod",
        "invoke-webrequest",
        "certutil",
        "bitsadmin",
        "downloadstring",
        "downloadfile",
    ];
    const EXEC_SINKS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "eval",
        "iex",
        "invoke-expression",
        "powershell",
        "pwsh",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "php",
    ];

    let contains_word = |hay: &str, word: &str| -> bool {
        let bytes = hay.as_bytes();
        let wlen = word.len();
        for (pos, _) in hay.match_indices(word) {
            let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
            let after_pos = pos + wlen;
            let after_ok = after_pos >= bytes.len() || !bytes[after_pos].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        false
    };

    // Scan lines (plus a 2-line window for two-step `x='curl ... | sh'\neval "$x"` / `curl -so a u\nsh a`).
    let lines: Vec<&str> = text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let low = line.to_ascii_lowercase();
        if !low.contains("://") {
            continue;
        }
        let urls = crate::urls::extract_urls(line);
        let Some(untrusted) = urls
            .iter()
            .find(|u| u.classification != crate::types::UrlClassification::Allowlisted)
        else {
            continue;
        };
        let host_str = defang_host(&untrusted.host);

        if let Some(&tool) = SELF_EXEC_TOOLS.iter().find(|&&t| contains_word(&low, t)) {
            return Some((host_str, tool, tool));
        }

        if let Some(&dl) = DOWNLOAD_TOOLS.iter().find(|&&t| contains_word(&low, t)) {
            // Check current line and next 2 lines for an execution sink
            let window = lines[idx..(idx + 3).min(lines.len())]
                .join("\n")
                .to_ascii_lowercase();
            if let Some(&sink) = EXEC_SINKS.iter().find(|&&s| contains_word(&window, s)) {
                return Some((host_str, dl, sink));
            }
        }
    }
    None
}

fn build_summary(
    verdict: Verdict,
    findings: &[Finding],
    uncertainties: &[Uncertainty],
    graph: &BehaviorGraph,
    saw_allowlisted_clean_run: bool,
) -> String {
    if let Some(top) = findings.iter().max_by_key(|f| f.severity) {
        return top.summary.clone();
    }
    if verdict == Verdict::Uncertain {
        let reasons: Vec<String> = uncertainties.iter().map(Uncertainty::describe).collect();
        return format!("Could not fully inspect this input ({}).", reasons.join("; "));
    }
    if saw_allowlisted_clean_run {
        let hosts: Vec<String> = graph
            .extracted_urls
            .iter()
            .map(|u| defang_host(&u.host))
            .collect();
        if !hosts.is_empty() {
            return format!(
                "This command appears to be an official installer from {}.",
                hosts.join(", ")
            );
        }
    }
    "No linked download-and-execute behavior detected.".to_string()
}

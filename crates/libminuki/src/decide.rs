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
    // Deduplicate identical `Run` effects (same incoming edges, interpreter, and obfuscations)
    // so repeating `sh a` 4,500 times after a multi-URL fetch runs upstream traversal once (MR-33).
    let mut seen_run_sigs: std::collections::HashSet<(&[EffectId], &str, &[ObfuscationKind])> =
        std::collections::HashSet::new();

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
                let sig = (
                    graph.incoming_edges(eff_id),
                    interpreter.as_str(),
                    effect.obfuscations.as_slice(),
                );
                if !seen_run_sigs.insert(sig) {
                    continue;
                }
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
    // 5c. Safety net: if a single pipeline contained both a downloader and an
    //     unlinked shell/exec stage, report `PossibleMissedLink` (report-only
    //     for all accounts) instead of silently returning `Clean`.
    // ------------------------------------------------------------------------
    if graph.saw_dl_exec_pipeline
        && !saw_linked_remote_run
        && !saw_allowlisted_clean_run
        && !findings.iter().any(|f| f.severity >= Severity::High)
        && !uncertainties.contains(&Uncertainty::PossibleMissedLink)
    {
        uncertainties.push(Uncertainty::PossibleMissedLink);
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
        if hosts.len() >= 8 {
            break;
        }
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

/// Tightened MR-10/MR-31 fallback scan executed ONLY when a parse/eval/truncation limit was hit.
/// Never pairs unrelated commands on separate lines — requires either:
/// 1. A self-executing remote LOLBin (`mshta`, `msiexec`, `regsvr32`, `rundll32`, `osascript`) on
///    the same line as a non-allowlisted URL, OR
/// 2. A download tool and an execution sink in the **same pipeline** (`|`) targeting an untrusted
///    URL (including bare domains like `drop.example/a`) or a dynamic `$var` operand, OR
/// 3. A download tool saving an untrusted URL to an explicit filename `<f>` and a later line
///    executing that **exact same filename** `<f>`.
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

    // Track explicit downloaded filenames `(basename, host_str, dl_tool)` so we only match when
    // a later line executes that exact same filename (never `> d.json` + `bash build.sh`!).
    let mut saved_files: Vec<(String, String, &'static str)> = Vec::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();

        // 1. Check whether this line runs a previously downloaded filename (`sh a`, `bash a`, `./a`)
        if !saved_files.is_empty() {
            let tokens: Vec<&str> = low
                .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|'))
                .filter(|t| !t.is_empty())
                .collect();
            for (fname, host_str, dl) in &saved_files {
                let ran_file = tokens.windows(2).any(|w| {
                    let cmd_b = w[0].rsplit('/').next().unwrap_or(w[0]);
                    let arg_b = w[1]
                        .trim_matches(|c| matches!(c, '"' | '\'' | '<'))
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or("");
                    EXEC_SINKS.contains(&cmd_b) && arg_b == fname.as_str()
                }) || tokens.iter().any(|t| {
                    (t.starts_with("./") || t.starts_with('/'))
                        && t.rsplit('/').next().unwrap_or("") == fname.as_str()
                });
                if ran_file {
                    return Some((host_str.clone(), *dl, "saved script"));
                }
            }
        }

        let urls = crate::urls::extract_urls(trimmed);
        let untrusted = urls
            .iter()
            .find(|u| u.classification != crate::types::UrlClassification::Allowlisted);

        // 2. Self-executing LOLBin on the same line as an untrusted URL
        if let Some(u) = untrusted
            && let Some(&tool) = SELF_EXEC_TOOLS.iter().find(|&&t| contains_word(&low, t))
        {
            return Some((defang_host(&u.host), tool, tool));
        }

        // 3. Same-pipeline download -> exec (`curl ... | sh`, `curl -s drop.example/a | sh`,
        //    `curl -s $u | sh`, `x='curl -s http://... | sh'`)
        if let Some(&dl) = DOWNLOAD_TOOLS.iter().find(|&&t| contains_word(&low, t)) {
            if let Some((pipe_lhs, pipe_rhs)) = low.split_once('|') {
                // Ignore `||` logical OR as a pipe
                if !pipe_rhs.starts_with('|')
                    && contains_word(pipe_lhs, dl)
                    && let Some(&sink) = EXEC_SINKS.iter().find(|&&s| contains_word(pipe_rhs, s))
                {
                    let has_dynamic_var = pipe_lhs.contains('$');
                    if let Some(u) = untrusted {
                        return Some((defang_host(&u.host), dl, sink));
                    }
                    if has_dynamic_var && urls.is_empty() {
                        return Some(("an unverified source".to_string(), dl, sink));
                    }
                }
            }

            // 4. Record explicit saved filename (`-o <file>`, `-O <file>`, `> <file>`, `-OutFile <file>`)
            if let Some(u) = untrusted {
                let host_str = defang_host(&u.host);
                let toks: Vec<&str> = low.split_whitespace().collect();
                for (ti, &tok) in toks.iter().enumerate() {
                    let is_out_flag = matches!(tok, "-o" | "--output" | "-outfile" | ">")
                        || (dl == "curl"
                            && tok.starts_with('-')
                            && !tok.starts_with("--")
                            && tok.ends_with('o')
                            && tok.len() > 2);
                    if is_out_flag
                        && let Some(&next) = toks.get(ti + 1)
                        && let Some(bname) = next
                            .trim_matches(|c| matches!(c, '"' | '\'' | ';'))
                            .rsplit(['/', '\\'])
                            .next()
                            .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    {
                        if saved_files.len() < 32 {
                            saved_files.push((bname.to_string(), host_str.clone(), dl));
                        }
                    }
                }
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

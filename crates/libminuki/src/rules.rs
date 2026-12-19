use std::collections::HashSet;

use crate::chain::{
    CrossBlockTracker, base_name, command_download_hits, is_interpreter, is_python,
    runs_downloaded_file, skip_wrappers,
};
use crate::credentials::credential_access_hits;
use crate::deobfuscate::deobfuscate;
use crate::installer::is_plain_allowlisted_install;
use crate::types::{
    ExtractedUrl, Finding, InspectConfig, ObfuscationKind, Report, RuleId, Severity,
    UrlClassification,
};
use crate::unicode::normalize_unicode;
use crate::urls::{defang_host, extract_urls, is_private_unc_host, looks_like_bare_host_or_url};

/// Safety valve only: the input limit already bounds the work. Hitting it marks the report as
/// truncated, so snippets are never skipped silently.
const MAX_SNIPPETS: usize = 50_000;

/// Primary entry point used by `libminuki::inspect` and `inspect_with_config`.
pub(crate) fn run_inspection(input: &str, raw_cfg: &InspectConfig) -> Report {
    let cfg = raw_cfg.clamped();
    let norm = normalize_unicode(input, cfg.max_input_bytes);

    let mut report = if cfg.document_mode {
        run_document_inspection(&norm.text, norm.truncated, &norm.signals, &cfg)
    } else {
        run_command_inspection(&norm.text, norm.truncated, &norm.signals, &cfg, None)
    };

    // An uninspected tail is not a clean result: padding is the cheapest way to hide a payload.
    if report.truncated && report.severity < Severity::Medium {
        report.severity = Severity::Medium;
        report.summary =
            "Input was too large to inspect completely. Review it manually before trusting it."
                .to_string();
    }
    report
}

fn run_document_inspection(
    text: &str,
    truncated: bool,
    unicode_signals: &[ObfuscationKind],
    cfg: &InspectConfig,
) -> Report {
    let r4_lure = detect_clickfix_lure(text);
    let snippets = extract_document_snippets(text);

    if snippets.is_empty() {
        // No code blocks or command lines: evaluate prose only for R4 / standalone inline payloads
        return run_command_inspection(text, truncated, unicode_signals, cfg, r4_lure);
    }

    let mut worst_severity = Severity::Info;
    let mut best_deobfuscated = text.to_string();
    let mut all_decoded = Vec::new();
    let mut all_urls: Vec<ExtractedUrl> = Vec::new();
    let mut all_obf: Vec<ObfuscationKind> = unicode_signals.to_vec();
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut max_rounds = 1usize;
    let mut truncated = truncated || snippets.len() > MAX_SNIPPETS;
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut cross_block = CrossBlockTracker::default();
    let mut cross_block_triggered = false;

    for snippet in snippets.into_iter().take(MAX_SNIPPETS) {
        let sub = run_command_inspection(&snippet, false, &[], cfg, r4_lure.clone());
        max_rounds = max_rounds.max(sub.rounds);
        truncated |= sub.truncated;

        // Track downloaded filenames from untrusted snippets across separate code blocks so
        // Block 1 (`curl ... -o x.sh`) + Block 2 (`bash x.sh`) is caught without flagging
        // allowlisted two-step official installers or unrelated files.
        let sub_lower = sub.deobfuscated.to_ascii_lowercase();
        let has_untrusted_source = !sub.extracted_urls.is_empty()
            && sub
                .extracted_urls
                .iter()
                .any(|u| u.classification != UrlClassification::Allowlisted);
        if cross_block.has_tracked_files() && cross_block.scan_snippet(&sub_lower) {
            cross_block_triggered = true;
        } else if has_untrusted_source || !sub.obfuscations.is_empty() {
            let _ = cross_block.scan_snippet(&sub_lower);
        }

        if sub.severity > worst_severity
            || (sub.severity == worst_severity && !sub.obfuscations.is_empty() && all_obf.is_empty())
        {
            worst_severity = sub.severity;
            best_deobfuscated = sub.deobfuscated.clone();
        }
        for d in sub.decoded_payloads {
            if !all_decoded.contains(&d) {
                all_decoded.push(d);
            }
        }
        for u in sub.extracted_urls {
            if seen_urls.insert(u.normalized.clone()) {
                all_urls.push(u);
            }
        }
        for o in sub.obfuscations {
            if !all_obf.contains(&o) {
                all_obf.push(o);
            }
        }
        for f in sub.findings {
            if let Some(existing) = all_findings.iter_mut().find(|e| e.rule == f.rule) {
                if f.severity > existing.severity {
                    *existing = f;
                }
            } else {
                all_findings.push(f);
            }
        }
    }

    // Surface cross-block download-then-execute findings (Block 1 downloads x, Block 2 runs x).
    if cross_block_triggered && worst_severity < Severity::High {
        let sev = if r4_lure.is_some() || !all_obf.is_empty() {
            Severity::Critical
        } else {
            Severity::High
        };
        let hosts = format_defanged_hosts(&all_urls);
        let summary = if hosts.is_empty() {
            "Comment downloads a file in one snippet and executes it in another.".to_string()
        } else {
            format!(
                "Comment downloads a file from {} and executes it in a subsequent snippet.",
                hosts
            )
        };
        worst_severity = worst_severity.max(sev);
        all_findings.push(Finding {
            rule: RuleId::R3,
            severity: sev,
            summary,
            detail: "Tracked downloaded filename from an earlier code block being executed in a later snippet.".to_string(),
        });
    }

    // If R4 lure was found in surrounding prose and no snippet produced a finding yet, surface R4
    if let Some(lure_detail) = &r4_lure {
        if !all_findings.iter().any(|f| f.rule == RuleId::R4) {
            let sev = if worst_severity >= Severity::High {
                Severity::Critical
            } else {
                Severity::Medium
            };
            worst_severity = worst_severity.max(sev);
            all_findings.push(Finding {
                rule: RuleId::R4,
                severity: sev,
                summary: "Surrounded by ClickFix / Run-box social engineering instructions."
                    .to_string(),
                detail: lure_detail.clone(),
            });
        }
    }

    let summary = build_plain_summary(worst_severity, &all_findings, &all_urls, &all_obf);

    Report {
        severity: worst_severity,
        summary,
        original: text.to_string(),
        deobfuscated: best_deobfuscated,
        decoded_payloads: all_decoded,
        extracted_urls: all_urls,
        obfuscations: all_obf,
        findings: all_findings,
        rounds: max_rounds,
        truncated,
    }
}

fn run_command_inspection(
    text: &str,
    truncated: bool,
    unicode_signals: &[ObfuscationKind],
    cfg: &InspectConfig,
    external_lure: Option<String>,
) -> Report {
    let joined = join_continued_lines(text);
    let deob = deobfuscate(&joined, cfg);

    let mut obfuscations: Vec<ObfuscationKind> = unicode_signals.to_vec();
    for sig in &deob.signals {
        if !obfuscations.contains(sig) {
            obfuscations.push(*sig);
        }
    }

    // Combine deobfuscated text + decoded payloads for URL extraction and rule evaluation
    let mut analysis_corpus = deob.text.clone();
    for payload in &deob.decoded_payloads {
        if !analysis_corpus.contains(payload.as_str()) {
            analysis_corpus.push('\n');
            analysis_corpus.push_str(payload);
        }
    }

    let extracted_urls = extract_urls(&analysis_corpus);
    let signals = analyze_primitives(&analysis_corpus, &extracted_urls);
    let lure_detail = external_lure.or_else(|| detect_clickfix_lure(text));

    let mut findings: Vec<Finding> = Vec::new();
    let has_obfuscation = !obfuscations.is_empty();
    let has_strong_obfuscation = obfuscations.iter().any(|o| {
        !matches!(o, ObfuscationKind::StringConcat)
            || (signals.has_download && signals.has_exec)
    });

    // Check allowlist eligibility: ALL extracted URLs must be allowlisted, no obfuscation, no evasion flags, no R5 tampering, no R4 lure
    let all_urls_allowlisted = !extracted_urls.is_empty()
        && extracted_urls
            .iter()
            .all(|u| u.classification == UrlClassification::Allowlisted);

    // ------------------------------------------------------------------------
    // Rule R1: Obfuscated download-and-execute (Critical)
    // ------------------------------------------------------------------------
    if signals.has_download && signals.has_exec && has_obfuscation && has_strong_obfuscation {
        let hosts = format_defanged_hosts(&extracted_urls);
        let techniques: Vec<&str> = obfuscations.iter().map(|o| o.label()).collect();
        let summary = if hosts.is_empty() {
            "Obfuscated command downloads and executes remote code.".to_string()
        } else {
            format!(
                "Obfuscated command downloads and executes remote code from {}.",
                hosts
            )
        };
        findings.push(Finding {
            rule: RuleId::R1,
            severity: Severity::Critical,
            summary,
            detail: format!(
                "Detected obfuscation ({}) combined with download ({}) and execution ({}).",
                techniques.join(", "),
                signals.download_hits.join(", "),
                signals.exec_hits.join(", "),
            ),
        });
    }

    // ------------------------------------------------------------------------
    // Rule R2: Encoded shell execution (Critical when malicious)
    // ------------------------------------------------------------------------
    if deob.saw_ps_encoded_command || obfuscations.contains(&ObfuscationKind::EncodedCommand) {
        let decoded_malicious = signals.has_download
            || signals.has_defender_tamper
            || signals.has_credential_access
            || signals.has_exfil
            || signals.has_evasion_flags
            || signals.has_exec_inside_decoded(&deob.decoded_payloads);

        if decoded_malicious {
            let hosts = format_defanged_hosts(&extracted_urls);
            let summary = if !hosts.is_empty() {
                format!(
                    "Encoded PowerShell command downloads or runs hidden code from {}.",
                    hosts
                )
            } else {
                "Encoded PowerShell command executes hidden or high-risk actions.".to_string()
            };
            findings.push(Finding {
                rule: RuleId::R2,
                severity: Severity::Critical,
                summary,
                detail: format!(
                    "PowerShell -EncodedCommand decoded payload with suspicious indicators (download={}, evasion_flags={}, security_tamper={}).",
                    signals.has_download,
                    signals.has_evasion_flags,
                    signals.has_defender_tamper || signals.has_credential_access
                ),
            });
        } else if signals.has_evasion_flags {
            findings.push(Finding {
                rule: RuleId::R2,
                severity: Severity::High,
                summary: "Encoded PowerShell command runs with hidden window or policy bypass."
                    .to_string(),
                detail: "Detected PowerShell -EncodedCommand paired with evasion flags."
                    .to_string(),
            });
        } else {
            findings.push(Finding {
                rule: RuleId::R2,
                severity: Severity::Medium,
                summary: "PowerShell runs a Base64-encoded command (decoded payload appears benign)."
                    .to_string(),
                detail: "Decoded PowerShell -EncodedCommand did not match download or tampering primitives."
                    .to_string(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // Rule R3: Unobfuscated download-and-execute from untrusted host (High)
    // ------------------------------------------------------------------------
    let already_r1 = findings.iter().any(|f| f.rule == RuleId::R1);
    let already_r2_critical = findings
        .iter()
        .any(|f| f.rule == RuleId::R2 && f.severity == Severity::Critical);
    let has_actionable_r3_context = !extracted_urls.is_empty()
        || signals.has_remote_non_url_download
        || has_shell_composition(&analysis_corpus);
    if signals.has_download
        && signals.has_exec
        && has_actionable_r3_context
        && !already_r1
        && !already_r2_critical
    {
        let allowlisted_clean = all_urls_allowlisted
            && !has_obfuscation
            && !signals.has_stealth_evasion
            && !signals.has_defender_tamper
            && !signals.has_credential_access
            && lure_detail.is_none()
            && is_plain_allowlisted_install(&analysis_corpus, &signals.download_hits);

        if !allowlisted_clean {
            let hosts = format_defanged_hosts(&extracted_urls);
            let extra_risk = describe_url_risks(&extracted_urls);
            let sev = if lure_detail.is_some() || signals.has_evasion_flags {
                Severity::Critical
            } else {
                Severity::High
            };
            let summary = if hosts.is_empty() {
                "Command downloads and runs code from an unverified source.".to_string()
            } else {
                format!(
                    "Command downloads and runs code from {} without verifying the source.",
                    hosts
                )
            };
            findings.push(Finding {
                rule: RuleId::R3,
                severity: sev,
                summary,
                detail: format!(
                    "Download ({}) chained to execution ({}){}.",
                    signals.download_hits.join(", "),
                    signals.exec_hits.join(", "),
                    extra_risk,
                ),
            });
        }
    }

    // ------------------------------------------------------------------------
    // Rule R5: Credential / wallet / Defender-tampering primitives (High/Critical)
    // ------------------------------------------------------------------------
    if signals.has_defender_tamper
        || signals.has_credential_access
        // A webhook address alone is configuration. It takes a command to send something there.
        || (signals.has_exfil
            && (signals.has_credential_access || (signals.has_webhook_url && signals.has_download)))
    {
        let mut reasons = Vec::new();
        if signals.has_defender_tamper {
            reasons.push("disables or excludes antivirus/AMSI protections");
        }
        if signals.has_credential_access {
            reasons.push("targets browser credentials, SSH/cloud keys, or crypto wallets");
        }
        if signals.has_exfil || signals.has_webhook_url {
            reasons.push("sends local data to an external endpoint or webhook");
        }
        let sev = if has_obfuscation
            || (signals.has_credential_access && (signals.has_exfil || signals.has_webhook_url))
            || (signals.has_defender_tamper && signals.has_download)
        {
            Severity::Critical
        } else {
            Severity::High
        };
        findings.push(Finding {
            rule: RuleId::R5,
            severity: sev,
            summary: format!("Command {}.", reasons.join(" and ")),
            detail: format!("Matched security/credential primitives: {}.", signals.r5_hits.join(", ")),
        });
    }

    // ------------------------------------------------------------------------
    // Rule R4: ClickFix / Run-box social engineering lure framing
    // ------------------------------------------------------------------------
    if let Some(detail) = lure_detail {
        let has_cmd_threat = findings
            .iter()
            .any(|f| matches!(f.rule, RuleId::R1 | RuleId::R2 | RuleId::R3 | RuleId::R5) && f.severity >= Severity::High);
        let sev = if has_cmd_threat {
            Severity::Critical
        } else {
            Severity::Medium
        };
        findings.push(Finding {
            rule: RuleId::R4,
            severity: sev,
            summary: "Contains ClickFix / Run-box copy-paste instructions commonly used in malware lures."
                .to_string(),
            detail,
        });
    }

    // Also surface standalone bidi override / invisible char tricks even without download+exec
    if findings.is_empty() && obfuscations.contains(&ObfuscationKind::BidiOverride) {
        findings.push(Finding {
            rule: RuleId::R1,
            severity: Severity::Medium,
            summary: "Text contains hidden Unicode bidirectional override characters that can disguise commands."
                .to_string(),
            detail: "Detected Unicode bidi control characters (e.g., RLO U+202E).".to_string(),
        });
    }

    let severity = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);

    let summary = build_plain_summary(severity, &findings, &extracted_urls, &obfuscations);

    Report {
        severity,
        summary,
        original: text.to_string(),
        deobfuscated: deob.text,
        decoded_payloads: deob.decoded_payloads,
        extracted_urls,
        obfuscations,
        findings,
        rounds: deob.rounds,
        truncated: truncated || deob.clamped,
    }
}

/// Joins lines ending in a space and `^`, `\` or a backtick (cmd, POSIX and PowerShell line
/// continuations), so a command and its operands are inspected together. The space is required
/// because `C:\dir\` at the end of a line is a path.
fn join_continued_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let before = body.strip_suffix(['^', '\\', '`']);
        match before {
            Some(rest) if body.len() < line.len() && rest.ends_with([' ', '\t']) => {
                out.push_str(rest);
            }
            _ => out.push_str(line),
        }
    }
    out
}

// ============================================================================
// Primitive Detection
// ============================================================================

#[derive(Debug, Default)]
struct PrimitiveSignals {
    has_download: bool,
    has_remote_non_url_download: bool,
    has_exec: bool,
    has_evasion_flags: bool,
    has_stealth_evasion: bool,
    has_defender_tamper: bool,
    has_credential_access: bool,
    has_exfil: bool,
    has_webhook_url: bool,
    download_hits: Vec<&'static str>,
    exec_hits: Vec<&'static str>,
    r5_hits: Vec<&'static str>,
}

impl PrimitiveSignals {
    fn has_exec_inside_decoded(&self, decoded: &[String]) -> bool {
        decoded.iter().any(|d| {
            let l = d.to_ascii_lowercase();
            has_word(&l, "iex")
                || l.contains("invoke-expression")
                || has_word(&l, "start-process")
                || has_word(&l, "mshta")
                || l.contains("downloadstring")
                || l.contains("downloadfile")
        })
    }
}

fn push_hit(vec: &mut Vec<&'static str>, label: &'static str) {
    if !vec.contains(&label) {
        vec.push(label);
    }
}

fn analyze_primitives(text: &str, urls: &[ExtractedUrl]) -> PrimitiveSignals {
    let mut sig = PrimitiveSignals::default();
    let lower = text.to_ascii_lowercase();

    // --- Download primitives ---
    // Require download CLIs (`curl`, `wget`, `irm`, `iwr`, `Start-BitsTransfer`) to appear in
    // command position so package installs (`apt install curl`) or prose args do not count.
    for label in command_download_hits(&lower) {
        sig.has_download = true;
        push_hit(&mut sig.download_hits, label);
    }

    for (sub, label) in [
        ("downloadstring", "Net.WebClient.DownloadString"),
        ("downloadfile", "Net.WebClient.DownloadFile"),
        ("downloaddata", "Net.WebClient.DownloadData"),
        ("net.webclient", "Net.WebClient"),
        ("/dev/tcp/", "/dev/tcp"),
        (".urlopen(", "python urllib"),
        ("requests.get(", "python requests.get"),
    ] {
        if lower.contains(sub) {
            sig.has_download = true;
            push_hit(&mut sig.download_hits, label);
        }
    }

    // LOLBins: self-executing download+exec
    if (has_word(&lower, "mshta") || has_word(&lower, "mshta.exe"))
        && (!urls.is_empty()
            || lower.contains("http")
            || lower.contains("javascript:")
            || lower.contains("vbscript:"))
    {
        sig.has_download = true;
        sig.has_exec = true;
        push_hit(&mut sig.download_hits, "mshta");
        push_hit(&mut sig.exec_hits, "mshta");
    }

    if (has_word(&lower, "regsvr32") || has_word(&lower, "regsvr32.exe"))
        && (lower.contains("/i:http")
            || lower.contains("-i:http")
            || (!urls.is_empty() && (lower.contains("/i:") || lower.contains("scrobj.dll"))))
    {
        sig.has_download = true;
        sig.has_exec = true;
        push_hit(&mut sig.download_hits, "regsvr32");
        push_hit(&mut sig.exec_hits, "regsvr32");
    }

    if has_remote_msiexec(&lower) {
        sig.has_download = true;
        sig.has_exec = true;
        push_hit(&mut sig.download_hits, "msiexec");
        push_hit(&mut sig.exec_hits, "msiexec");
    }

    if (has_word(&lower, "certutil") || has_word(&lower, "certutil.exe"))
        && (lower.contains("-urlcache") || lower.contains("/urlcache") || !urls.is_empty())
    {
        sig.has_download = true;
        push_hit(&mut sig.download_hits, "certutil");
    }

    if (has_word(&lower, "bitsadmin") || has_word(&lower, "bitsadmin.exe"))
        && (lower.contains("/transfer") || lower.contains("-transfer") || !urls.is_empty())
    {
        sig.has_download = true;
        push_hit(&mut sig.download_hits, "bitsadmin");
    }

    // CrashFix / NexShield: `finger.exe user@host` remote script staging over TCP/79
    if (has_word(&lower, "finger") || has_word(&lower, "finger.exe")) && lower.contains('@') {
        sig.has_download = true;
        sig.has_remote_non_url_download = true;
        push_hit(&mut sig.download_hits, "finger.exe");
    }

    // DNS-TXT staging via `nslookup -q=txt` / `Resolve-DnsName -Type TXT`
    if (has_word(&lower, "nslookup")
        || has_word(&lower, "nslookup.exe")
        || lower.contains("resolve-dnsname"))
        && (lower.contains("=txt") || lower.contains(" txt"))
    {
        sig.has_download = true;
        sig.has_remote_non_url_download = true;
        push_hit(&mut sig.download_hits, "DNS TXT lookup");
    }

    // WebDAV / SMB UNC remote payload access (`\\host.tld\share\...` or `net use \\host.tld\...`)
    if urls.iter().any(|u| u.normalized.starts_with("smb://")) {
        sig.has_download = true;
        push_hit(&mut sig.download_hits, "WebDAV/UNC share");
        if lower.contains(".exe")
            || lower.contains(".bat")
            || lower.contains(".cmd")
            || lower.contains(".ps1")
            || lower.contains(".vbs")
            || lower.contains(".hta")
            || lower.contains(".dll")
            || lower.contains("net use")
        {
            sig.has_exec = true;
            push_hit(&mut sig.exec_hits, "remote UNC execution");
        }
    }

    // --- Execution primitives ---
    let ps_execs = [
        ("iex", "iex"),
        ("invoke-expression", "Invoke-Expression"),
        ("icm", "Invoke-Command"),
        ("invoke-command", "Invoke-Command"),
    ];
    for (kw, label) in ps_execs {
        if has_word(&lower, kw) {
            sig.has_exec = true;
            push_hit(&mut sig.exec_hits, label);
        }
    }

    // Direct remote launch via Start-Process / wscript / cscript (local file launches are
    // handled by `chain::runs_downloaded_file` only when the target was downloaded).
    if let Some(label) = detect_remote_launcher(&lower) {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, label);
    }

    // PowerShell call operator `& (irm ...)` or `. (irm ...)`
    // (but not `a && (b)`, which is an ordinary subshell).
    let has_call_operator = ["& (", "&("].iter().any(|op| {
        lower
            .match_indices(op)
            .any(|(idx, _)| !lower[..idx].ends_with('&'))
    });
    if sig.has_download && has_call_operator {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "PowerShell call operator &");
    }

    // PowerShell `iex`-free execution: `[ScriptBlock]::Create(...)`
    if lower.contains("scriptblock]::create") || lower.contains("scriptblock::create") {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "[ScriptBlock]::Create");
    }

    // PowerShell wildcard / alias evasion (`&(gcm *i*e*x*)`, `&(Get-Command *voke-Ex*)`, `&(gal *i*e*x*)`, `sal x iex`)
    if has_ps_dynamic_exec_evasion(&lower) {
        sig.has_exec = true;
        sig.has_evasion_flags = true;
        sig.has_stealth_evasion = true;
        push_hit(&mut sig.exec_hits, "PowerShell dynamic command lookup");
    }

    // Python inline code execution (`python3 -c "import requests; exec(...)"`). Requires `-c` or a
    // here-document: tracebacks also name `subprocess.py` next to a URL.
    if (has_word(&lower, "python") || has_word(&lower, "python3"))
        && (lower.contains(" -c") || lower.contains("<<"))
        && (lower.contains("exec(")
            || lower.contains("eval(")
            || lower.contains("os.system(")
            || lower.contains("subprocess."))
    {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "python exec");
    }

    // Node.js inline code that fetches and evaluates (`node -e "fetch(...).then(eval)"`)
    if has_word(&lower, "node")
        && (lower.contains(" -e") || lower.contains(" --eval"))
        && (lower.contains("fetch(") || lower.contains("http.get(") || lower.contains("https.get("))
        && (has_word(&lower, "eval")
            || lower.contains("child_process")
            || lower.contains("new function("))
    {
        sig.has_download = true;
        sig.has_exec = true;
        push_hit(&mut sig.download_hits, "node fetch");
        push_hit(&mut sig.exec_hits, "node eval");
    }

    // macOS ClickFix / AMOS: `osascript -e 'do shell script ...'`
    if has_word(&lower, "osascript")
        && (lower.contains("do shell script") || lower.contains(" -e ") || sig.has_download)
    {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "osascript");
    }

    // `conhost.exe --headless` silent stager wrapper
    if (has_word(&lower, "conhost") || has_word(&lower, "conhost.exe"))
        && lower.contains("--headless")
    {
        sig.has_evasion_flags = true;
        sig.has_stealth_evasion = true;
        if sig.has_download
            || has_word(&lower, "cmd")
            || has_word(&lower, "cmd.exe")
            || has_word(&lower, "powershell")
            || has_word(&lower, "pwsh")
            || !urls.is_empty()
        {
            sig.has_exec = true;
            push_hit(&mut sig.exec_hits, "conhost --headless");
        }
    }

    // Pipe into interpreter (`| sh`, `| bash`, `| python3`, `| cmd`, `| powershell`, `| sudo sh`)
    if let Some(interp) = detect_pipe_to_interpreter(&lower) {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, interp);
    }

    // Shell `-c` / `eval` / `source <(...)` wrapping download
    if has_shell_eval_or_subshell(&lower) {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "shell eval/subshell");
    }

    // Download-then-execute chains (`certutil ... a.exe && a.exe`, `curl -o x ... && chmod +x x && ./x`, `&& start ...`)
    if sig.has_download
        && (lower.contains("com.apple.quarantine") || runs_downloaded_file(&lower))
    {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "chained binary/script execution");
    }

    // `cmd /c` / `cmd.exe /c` only when its own command segment carries a download, remote URL,
    // UNC share, or LOLBin (running a downloaded local file is handled by `chain.rs`).
    if has_remote_cmd_c(&lower) {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "cmd /c");
    }

    // `rundll32` only when its own segment has javascript:/vbscript: or a remote URL/UNC
    // (running a downloaded local DLL is handled by `chain.rs`).
    if has_remote_rundll32(&lower) {
        sig.has_exec = true;
        push_hit(&mut sig.exec_hits, "rundll32");
    }

    // --- Evasion flags ---
    // Stealth / hiding flags are never allowlisted even with official installer URLs.
    for flag in [
        "-windowstyle hidden",
        "-windowstyle h",
        "-w hidden",
        "-w h ",
        "-win hidden",
        "--headless",
    ] {
        if lower.contains(flag) {
            sig.has_evasion_flags = true;
            sig.has_stealth_evasion = true;
        }
    }
    if lower.ends_with("-w h") {
        sig.has_evasion_flags = true;
        sig.has_stealth_evasion = true;
    }

    // ExecutionPolicy bypass escalates untrusted URLs to Critical, while plain allowlisted
    // official installers (e.g. uv, Chocolatey) that document `-ExecutionPolicy ByPass` stay quiet.
    for flag in [
        "-ep bypass",
        "-exec bypass",
        "-executionpolicy bypass",
        "-executionpolicy unrestricted",
        "set-executionpolicy bypass",
    ] {
        if lower.contains(flag) {
            sig.has_evasion_flags = true;
        }
    }

    // FileFix whitespace-padding trick: 24+ spaces followed by `#` to scroll command off Explorer address bar
    if has_filefix_comment_padding(text) && (sig.has_download || sig.has_exec) {
        sig.has_evasion_flags = true;
        sig.has_stealth_evasion = true;
    }

    // macOS Gatekeeper quarantine stripping paired with download/exec
    if (lower.contains("com.apple.quarantine") || lower.contains("xattr -cr") || lower.contains("xattr -c "))
        && (sig.has_download || sig.has_exec)
    {
        sig.has_evasion_flags = true;
        sig.has_stealth_evasion = true;
    }

    // --- R5: Defender / AMSI / Gatekeeper tampering ---
    for (pat, label) in [
        ("amsiinitfailed", "AMSI bypass (amsiInitFailed)"),
        ("amsiutils", "AMSI bypass (AmsiUtils)"),
        ("sc stop windefend", "stop Windows Defender"),
        ("sc config windefend", "disable Windows Defender"),
        ("net stop windefend", "stop Windows Defender"),
        ("disablerealtimemonitoring", "DisableRealtimeMonitoring"),
        ("spctl --master-disable", "disable macOS Gatekeeper"),
    ] {
        if lower.contains(pat) {
            sig.has_defender_tamper = true;
            push_hit(&mut sig.r5_hits, label);
        }
    }

    // Naming the cmdlet is a question; passing it parameters changes the configuration.
    for (cmdlet, label) in [
        ("add-mppreference", "Add-MpPreference"),
        ("set-mppreference", "Set-MpPreference"),
    ] {
        if lower.match_indices(cmdlet).any(|(idx, _)| {
            lower[idx + cmdlet.len()..]
                .trim_start()
                .starts_with(['-', '@'])
        }) {
            sig.has_defender_tamper = true;
            push_hit(&mut sig.r5_hits, label);
        }
    }

    // --- R5: Browser credentials / crypto wallets / SSH-cloud keys ---
    for label in credential_access_hits(&lower) {
        sig.has_credential_access = true;
        push_hit(&mut sig.r5_hits, label);
    }

    // --- R5: Exfiltration / Webhook sinks ---
    if urls
        .iter()
        .any(|u| u.classification == UrlClassification::WebhookSink)
    {
        sig.has_webhook_url = true;
        sig.has_exfil = true;
        push_hit(&mut sig.r5_hits, "webhook/bot exfiltration endpoint");
    }
    if (lower.contains("-method post") || lower.contains("-x post") || lower.contains("--data-binary @") || lower.contains("-d @") || lower.contains("-f \"file=@") || lower.contains("-f file=@"))
        && (sig.has_credential_access || sig.has_webhook_url)
    {
        sig.has_exfil = true;
        push_hit(&mut sig.r5_hits, "HTTP POST data upload");
    }

    sig
}

fn detect_pipe_to_interpreter(lower: &str) -> Option<&'static str> {
    let mut python_runs_input: Option<bool> = None;
    let mut offset = 0usize;
    let mut prev_pos = 0usize;
    let mut pipeline_has_non_file_source = false;

    while let Some(rel_idx) = lower[offset..].find('|') {
        let pipe_idx = offset + rel_idx;
        let after = &lower[pipe_idx + 1..];
        // Skip `||` boolean OR (starts a new pipeline)
        if after.starts_with('|') {
            offset = pipe_idx + 2;
            prev_pos = offset;
            pipeline_has_non_file_source = false;
            continue;
        }
        offset = pipe_idx + 1;

        // Inspect only the chunk since the previous pipe so the loop stays strictly O(n).
        let chunk = &lower[prev_pos..pipe_idx];
        prev_pos = offset;
        let stage_before = match chunk.rfind(['\n', ';']) {
            Some(i) => {
                pipeline_has_non_file_source = false;
                &chunk[i + 1..]
            }
            None => chunk,
        };
        let stage_before = match stage_before.rfind("&&") {
            Some(i) => {
                pipeline_has_non_file_source = false;
                &stage_before[i + 2..]
            }
            None => stage_before,
        };
        if !stage_is_plain_local_file_read(stage_before) {
            pipeline_has_non_file_source = true;
        }

        // If the entire pipeline upstream of `|` is a plain local file read (`cat other.sh | bash`)
        // with no download, decode, or subshell, leave it to `chain.rs` so only downloaded files
        // trigger a finding.
        if !pipeline_has_non_file_source {
            continue;
        }

        // Handle bash `|&` (pipe stdout+stderr into next command)
        let after = after.strip_prefix('&').unwrap_or(after).trim_start();
        // Stop at the end of this command: `|sh|tee` still runs `sh`, arguments on a later line
        // belong to something else, and rescanning the rest for every pipe would be quadratic.
        let stage = after.split(['|', '\n']).next().unwrap_or("");
        let tokens: Vec<&str> = stage
            .split_whitespace()
            .take(MAX_STAGE_TOKENS)
            .collect();
        let Some(command) = tokens.get(skip_wrappers(&tokens)..).filter(|c| !c.is_empty()) else {
            continue;
        };
        let base = base_name(command[0]).trim_matches(|c| matches!(c, ';' | ')' | '}' | '"' | '\''));
        if matches!(base, "iex" | "invoke-expression") {
            return Some("iex");
        }
        if !is_interpreter(base) {
            continue;
        }
        if is_python(base) {
            // `-m json.tool` must come first: in `python3 - -m json.tool` Python runs its input.
            let is_formatter = command.get(1) == Some(&"-m")
                && matches!(
                    command.get(2).map(|m| m.trim_end_matches([';', ')'])),
                    Some("json.tool" | "pprint")
                );
            // `-c` code only reads its input, unless it has some way to execute or save it.
            let is_reader = command.get(1) == Some(&"-c")
                && !*python_runs_input.get_or_insert_with(|| python_code_can_execute(lower));
            if is_formatter || is_reader {
                continue;
            }
            return Some("python");
        }
        return Some(match base.strip_suffix(".exe").unwrap_or(base) {
            "sh" => "sh",
            "bash" => "bash",
            "zsh" => "zsh",
            "dash" => "dash",
            "ksh" => "ksh",
            "ash" => "ash",
            "perl" => "perl",
            "ruby" => "ruby",
            "node" => "node",
            "php" => "php",
            "cmd" => "cmd",
            "powershell" | "pwsh" => "powershell",
            "osascript" => "osascript",
            _ => "script interpreter",
        });
    }
    None
}

/// Wrapper chains longer than this are not realistic.
const MAX_STAGE_TOKENS: usize = 64;

/// Deliberately broad: anything here keeps `| python3 -c ...` flagged.
fn python_code_can_execute(lower: &str) -> bool {
    [
        "exec", "eval", "compile", "system", "popen", "subprocess", "spawn", "__", "getattr",
        "marshal", "pickle", "importlib", "runpy", "ctypes", "open(", "write", "pty", "globals",
        "builtins", "vars(",
    ]
    .iter()
    .any(|w| lower.contains(w))
}

/// `bash <(curl ...)`, `bash -x <(curl ...)`, `source <(wget ...)`, `python3 <(curl ...)`.
/// `diff <(curl a) <(curl b)` only reads, so the command in front decides. Runs in linear time.
fn runs_downloaded_process_substitution(lower: &str) -> bool {
    let mut next_close = NextMatch::new(&[")"]);
    let mut next_fetch = NextMatch::new(&["curl", "wget"]);
    let mut command_start = 0usize;
    let mut scanned = 0usize;
    for (at, _) in lower.match_indices("<(") {
        if let Some(sep) = lower[scanned..at].rfind(['\n', ';', '|', '&', '(']) {
            command_start = scanned + sep + 1;
        }
        scanned = at;
        let fetch = next_fetch.at_or_after(lower, at);
        if fetch == usize::MAX {
            return false;
        }
        if fetch > next_close.at_or_after(lower, at) {
            continue;
        }
        let tokens: Vec<&str> = lower[command_start..at]
            .split_whitespace()
            .take(MAX_STAGE_TOKENS)
            .collect();
        let runs_it = tokens.get(skip_wrappers(&tokens)).is_some_and(|head| {
            let base = base_name(head);
            is_interpreter(base) || matches!(base, "source" | ".")
        });
        if runs_it {
            return true;
        }
    }
    false
}

/// Remembers the next match of any pattern, so forward queries cost one pass in total.
struct NextMatch {
    patterns: &'static [&'static str],
    found: Vec<Option<usize>>,
}

impl NextMatch {
    fn new(patterns: &'static [&'static str]) -> Self {
        Self {
            patterns,
            found: vec![None; patterns.len()],
        }
    }

    fn at_or_after(&mut self, text: &str, from: usize) -> usize {
        for (pattern, found) in self.patterns.iter().zip(&mut self.found) {
            if found.is_none_or(|f| f < from) {
                *found = Some(text[from..].find(pattern).map_or(usize::MAX, |i| from + i));
            }
        }
        self.found.iter().flatten().copied().min().unwrap_or(usize::MAX)
    }
}

fn has_shell_eval_or_subshell(lower: &str) -> bool {
    // `bash -c "$(curl ...)"`, `/bin/bash -c "$(curl ...)"`, `sh -c "$(wget ...)"`
    let has_c_exec = (lower.contains("bash -c")
        || lower.contains("sh -c")
        || lower.contains("zsh -c"))
        && (lower.contains("$(") || lower.contains('`'));
    let has_eval = has_word(lower, "eval") && (lower.contains("$(") || lower.contains('`'));
    has_c_exec || has_eval || runs_downloaded_process_substitution(lower)
}

/// Returns true when a pipeline stage is strictly a local file reader (`cat foo.sh`, `type a.ps1`)
/// with no download, decoder, or subshell, so `chain.rs` decides whether the file was downloaded.
fn stage_is_plain_local_file_read(stage: &str) -> bool {
    let trimmed = stage.trim();
    if trimmed.is_empty()
        || trimmed.contains("$(")
        || trimmed.contains("<(")
        || trimmed.contains('`')
        || trimmed.contains("http://")
        || trimmed.contains("https://")
        || trimmed.contains("ftp://")
        || trimmed.contains("base64")
    {
        return false;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().take(MAX_STAGE_TOKENS).collect();
    let Some(cmd) = tokens.get(skip_wrappers(&tokens)..).filter(|c| !c.is_empty()) else {
        return false;
    };
    let head = base_name(cmd[0]);
    let head = head.strip_suffix(".exe").unwrap_or(head);
    matches!(
        head,
        "cat" | "type" | "get-content" | "gc" | "head" | "tail" | "more" | "less"
    ) && cmd.len() >= 2
}

/// Direct remote launch via `Start-Process` / `saps` / `wscript` / `cscript` when a remote URL
/// or UNC path appears in the same command segment.
fn detect_remote_launcher(lower: &str) -> Option<&'static str> {
    for segment in lower.split(['\n', ';', '|']) {
        for sub in segment.split("&&") {
            let trimmed = sub.trim();
            if trimmed.is_empty() {
                continue;
            }
            let has_remote = trimmed.contains("http://")
                || trimmed.contains("https://")
                || trimmed.contains("ftp://")
                || trimmed.contains("\\\\");
            if !has_remote {
                continue;
            }
            if has_word(trimmed, "start-process") || has_word(trimmed, "saps") {
                return Some("Start-Process");
            }
            if has_word(trimmed, "wscript") || has_word(trimmed, "wscript.exe") {
                return Some("wscript");
            }
            if has_word(trimmed, "cscript") || has_word(trimmed, "cscript.exe") {
                return Some("cscript");
            }
        }
    }
    None
}

/// `cmd /c` / `cmd.exe /c` only when its own command segment carries a download, remote URL,
/// UNC share, or self-executing LOLBin.
fn has_remote_cmd_c(lower: &str) -> bool {
    for segment in lower.split(['\n', ';', '|']) {
        for sub in segment.split("&&") {
            if !(has_word(sub, "cmd") || has_word(sub, "cmd.exe")) {
                continue;
            }
            if !(sub.contains(" /c ") || sub.contains(" /c\"") || sub.contains(" /k ")) {
                continue;
            }
            if sub.contains("http://")
                || sub.contains("https://")
                || sub.contains("ftp://")
                || sub.contains("\\\\")
                || has_word(sub, "curl")
                || has_word(sub, "curl.exe")
                || has_word(sub, "wget")
                || has_word(sub, "certutil")
                || has_word(sub, "bitsadmin")
                || has_word(sub, "mshta")
                || has_word(sub, "msiexec")
                || has_word(sub, "powershell")
                || has_word(sub, "pwsh")
                || has_word(sub, "finger")
                || has_word(sub, "nslookup")
            {
                return true;
            }
        }
    }
    false
}

/// `rundll32` only when its own segment has `javascript:`, `vbscript:`, or a remote URL/UNC.
fn has_remote_rundll32(lower: &str) -> bool {
    for segment in lower.split(['\n', ';', '|']) {
        for sub in segment.split("&&") {
            if !(has_word(sub, "rundll32") || has_word(sub, "rundll32.exe")) {
                continue;
            }
            if sub.contains("javascript:")
                || sub.contains("vbscript:")
                || sub.contains("http://")
                || sub.contains("https://")
                || sub.contains("ftp://")
                || sub.contains("\\\\")
            {
                return true;
            }
        }
    }
    false
}

/// Returns true only when `msiexec` receives a remote URL, host or UNC path as an operand, not when
/// one merely appears nearby (`# see https://docs.example`).
fn has_remote_msiexec(lower: &str) -> bool {
    lower.split(['\n', ';', '|']).any(|segment| {
        let mut tokens = segment
            .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '"' | '\''))
            .filter(|t| !t.is_empty())
            .skip_while(|t| !matches!(base_name(t), "msiexec" | "msiexec.exe"))
            .skip(1)
            .take_while(|t| !t.starts_with('#') && !matches!(*t, "&" | "&&"));
        tokens.any(|t| {
            if let Some(unc) = t.strip_prefix("\\\\") {
                let host = unc.split(['\\', '@']).next().unwrap_or("");
                return looks_like_bare_host_or_url(host) && !is_private_unc_host(host);
            }
            ["http://", "https://", "ftp://"].iter().any(|s| t.contains(s))
                || (t.contains('/') && looks_like_bare_host_or_url(t))
        })
    })
}

/// Returns true when the text contains shell command composition syntax (pipe, subshell, chain,
/// redirect, or explicit invocation parens) rather than bare English prose naming tools.
fn has_shell_composition(text: &str) -> bool {
    text.contains('|')
        || text.contains("$(")
        || text.contains("<(")
        || text.contains("&&")
        || text.contains(';')
        || text.contains('\n')
        || text.contains("&(")
        || text.contains("& (")
        || text.contains("iex(")
        || text.contains("iex (")
        || text.contains("IEX(")
        || text.contains("IEX (")
        || text.contains("/dev/tcp/")
}

/// Detect ClickFix / FileFix / Run-box social engineering lure framing (`R4`).
fn detect_clickfix_lure(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();

    let has_win_r = lower.contains("win+r")
        || lower.contains("win + r")
        || lower.contains("windows+r")
        || lower.contains("windows + r")
        || lower.contains("windows key + r")
        || lower.contains("⊞ + r")
        || lower.contains("⊞+r")
        || lower.contains("win+x")
        || lower.contains("win + x")
        || lower.contains("windows+x")
        || lower.contains("windows + x");

    let has_filefix = (lower.contains("file explorer")
        || lower.contains("windows explorer")
        || lower.contains("address bar")
        || lower.contains("location bar"))
        && (lower.contains("ctrl+l")
            || lower.contains("ctrl + l")
            || lower.contains("alt+d")
            || lower.contains("alt + d")
            || lower.contains("paste")
            || lower.contains("ctrl+v")
            || lower.contains("ctrl + v"));

    let has_paste_enter = (lower.contains("ctrl+v")
        || lower.contains("ctrl + v")
        || lower.contains("cmd+v")
        || lower.contains("cmd + v")
        || lower.contains("paste"))
        && (lower.contains("enter") || lower.contains("return") || lower.contains("run"));

    let has_imperative_shell = lower.contains("open powershell")
        || lower.contains("open windows powershell")
        || lower.contains("open terminal")
        || lower.contains("open command prompt")
        || lower.contains("open the run dialog")
        || lower.contains("press win")
        || lower.contains("press windows");

    let has_lure_pretext = lower.contains("verify you are human")
        || lower.contains("human verification")
        || lower.contains("complete the captcha")
        || lower.contains("cloudflare")
        || lower.contains("to fix this")
        || lower.contains("quick fix")
        || lower.contains("paste this command")
        || lower.contains("paste the following")
        || lower.contains("run this command in powershell")
        || lower.contains("run the following command");

    if has_win_r && (has_paste_enter || has_imperative_shell || has_lure_pretext) {
        return Some(
            "Detected Win+R / Win+X Run-box copy-paste instructions (ClickFix pattern)."
                .to_string(),
        );
    }
    if has_filefix && (has_paste_enter || has_lure_pretext) {
        return Some(
            "Detected File Explorer address-bar copy-paste instructions (FileFix pattern)."
                .to_string(),
        );
    }
    if has_imperative_shell && has_paste_enter && has_lure_pretext {
        return Some(
            "Detected imperative shell copy-paste instructions with lure framing.".to_string(),
        );
    }
    None
}

fn has_ps_dynamic_exec_evasion(lower: &str) -> bool {
    let wildcard_lookup = (lower.contains("gcm ")
        || lower.contains("get-command ")
        || lower.contains("gal ")
        || lower.contains("get-alias "))
        && (lower.contains("*i*e*x")
            || lower.contains("*voke-ex")
            || lower.contains("*nvoke-e")
            || lower.contains("*e*x*p*"));
    let alias_remap = (has_word(lower, "sal") || lower.contains("set-alias"))
        && (has_word(lower, "iex") || lower.contains("invoke-expression"));
    wildcard_lookup || alias_remap
}

fn has_filefix_comment_padding(text: &str) -> bool {
    for line in text.lines() {
        let mut run = 0usize;
        for ch in line.chars() {
            if ch == ' ' || ch == '\t' {
                run += 1;
            } else if ch == '#' && run >= 24 {
                return true;
            } else {
                run = 0;
            }
        }
    }
    false
}

/// Extract fenced code blocks, inline code spans, and command-looking lines from Markdown/prose.
///
/// Runs in linear time: this parses untrusted comments, and a slow comment would time out the
/// moderation job that is supposed to remove it.
fn extract_document_snippets(text: &str) -> Vec<String> {
    let mut snippets = SnippetSet::default();
    let mut in_fence = false;
    let mut fence_buf = String::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            if in_fence {
                let block = fence_buf.trim().to_string();
                if !block.is_empty() {
                    snippets.push(&block);
                }
                fence_buf.clear();
                in_fence = false;
            } else {
                in_fence = true;
            }
            continue;
        }
        if in_fence {
            fence_buf.push_str(line);
            fence_buf.push('\n');
        }
    }
    if in_fence {
        let block = fence_buf.trim().to_string();
        if !block.is_empty() {
            snippets.push(&block);
        }
    }

    // Inline code spans (`...`) outside fenced blocks.
    // Only treat backticks bounded by non-alphanumeric characters as Markdown delimiters so
    // PowerShell intra-word backtick evasion (e.g. `i`e`x (i`r`m ...)`) is not fragmented.
    let closers = inline_span_closers(text);
    let mut closer_idx = 0usize;
    let mut pos = 0usize; // Everything before `pos` has been consumed.
    while let Some(rel) = text[pos..].find('`') {
        let start = pos + rel;
        if text[start..].starts_with("```") {
            let after_open = start + 3;
            if let Some(close) = text[after_open..].find("```") {
                pos = after_open + close + 3;
                continue;
            } else {
                break;
            }
        }
        let prev_is_alnum = text[pos..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if prev_is_alnum {
            pos = start + 1;
            continue;
        }

        // `start` only moves forward, so `closer_idx` does too.
        while closers.get(closer_idx).is_some_and(|c| c.at <= start) {
            closer_idx += 1;
        }
        match closers.get(closer_idx) {
            Some(closer) if closer.line_start <= start => {
                let span = text[start + 1..closer.at].trim();
                if span.len() >= 6 {
                    snippets.push(span);
                }
                pos = closer.at + 1;
            }
            _ => pos = start + 1,
        }
    }

    // Standalone command-looking lines outside code fences (stripping Markdown list/quote prefixes
    // and checking an escape-stripped probe so backtick/caret evasion outside fences is still caught).
    let mut inside_fence = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            inside_fence = !inside_fence;
            continue;
        }
        if inside_fence || t.len() < 8 {
            continue;
        }
        let cleaned = strip_markdown_line_prefix(t);
        if cleaned.len() < 8 {
            continue;
        }

        push_command_line_or_labeled(cleaned, &mut snippets);

        // Handle Markdown bold/italic emphasis splitting commands outside fences
        // (e.g. `**c**url -s http://drop.example/a | **s**h` or `__i__ex (irm ...)`).
        if cleaned.contains("**") || cleaned.contains("__") {
            let de_emph = cleaned.replace("**", "").replace("__", "");
            let de_emph = strip_markdown_line_prefix(de_emph.trim());
            if de_emph.len() >= 8 {
                push_command_line_or_labeled(de_emph, &mut snippets);
            }
        }
    }

    // HTML `<pre>` / `<code>` blocks and HTML-entity/tag-split lines (GitHub renders raw HTML).
    if text.contains(['<', '&']) {
        extract_html_snippets(text, &mut snippets);
    }

    snippets.ordered
}

/// Extract `<pre>` / `<code>` blocks and HTML-obfuscated lines in linear time.
/// Decodes common HTML entities (`&#117;`, `&#x75;`, `&amp;`, `&lt;`, `&gt;`, `&quot;`) and
/// strips inline HTML tags (`<span>`, `<b>`, `<wbr>`, `<!--...-->`) that can split commands.
fn extract_html_snippets(text: &str, snippets: &mut SnippetSet) {
    let lower = text.to_ascii_lowercase();
    for (open_prefix, close_tag) in [("<pre", "</pre>"), ("<code", "</code>")] {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(open_prefix) {
            let start = pos + rel;
            let after_name = start + open_prefix.len();
            let valid_tag = lower
                .as_bytes()
                .get(after_name)
                .is_some_and(|b| *b == b'>' || b.is_ascii_whitespace() || *b == b'/');
            if !valid_tag {
                pos = after_name;
                continue;
            }
            let Some(gt_rel) = lower[after_name..].find('>') else {
                break;
            };
            let content_start = after_name + gt_rel + 1;
            // GitHub renders unclosed `<pre>` / `<code>` through the end of the body.
            let (content_end, next_pos) = match lower[content_start..].find(close_tag) {
                Some(close_rel) => (
                    content_start + close_rel,
                    content_start + close_rel + close_tag.len(),
                ),
                None => (text.len(), text.len()),
            };
            let cleaned = normalize_html_fragment(&text[content_start..content_end]);
            let trimmed = cleaned.trim();
            if trimmed.len() >= 6 {
                snippets.push(trimmed);
            }
            pos = next_pos;
        }
    }

    // Also probe standalone lines that contain HTML tags or character references outside `<pre>`.
    for line in text.lines() {
        if !line.contains(['<', '&']) {
            continue;
        }
        let normalized = normalize_html_fragment(line);
        let cleaned = strip_markdown_line_prefix(normalized.trim());
        if cleaned.len() >= 8 {
            push_command_line_or_labeled(cleaned, snippets);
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
    if line_looks_like_command(cleaned) {
        snippets.push(cleaned);
    }
}

fn normalize_html_fragment(raw: &str) -> String {
    // Pass 1: strip HTML comments and inline tags in strict linear time (preserving `<(`).
    let mut stripped = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut no_more_comment_end = false;
    while i < n {
        if bytes[i] == b'<' {
            // HTML comment `<!-- ... -->`
            if !no_more_comment_end && raw[i..].starts_with("<!--") {
                if let Some(end_rel) = raw[i + 4..].find("-->") {
                    i += 4 + end_rel + 3;
                    continue;
                } else {
                    no_more_comment_end = true;
                }
            }
            // HTML tag `<tag ...>` or `</tag>` (must start with ASCII letter or `/`, bounded scan,
            // and must not contain an unclosed nested `<` so repeated `<a<a...>` stays O(n)).
            let next_b = bytes.get(i + 1).copied();
            if next_b.is_some_and(|b| b.is_ascii_alphabetic() || b == b'/') {
                let limit = (i + 256).min(n);
                let mut gt_pos = None;
                for (j, &b) in bytes[i + 1..limit].iter().enumerate() {
                    if b == b'>' {
                        gt_pos = Some(i + 1 + j);
                        break;
                    }
                    if b == b'<' {
                        break;
                    }
                }
                if let Some(tag_end) = gt_pos {
                    let tag_inner = &raw[i + 1..tag_end];
                    // Block/break tags become newlines so adjacent commands don't fuse together.
                    let tag_name = tag_inner
                        .trim_start_matches('/')
                        .split(|c: char| c.is_ascii_whitespace() || c == '/')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if matches!(tag_name.as_str(), "br" | "p" | "div" | "li" | "tr") {
                        stripped.push('\n');
                    }
                    i = tag_end + 1;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        stripped.push(ch);
        i += ch.len_utf8();
    }

    // Pass 2: decode named and numeric HTML character references in one linear pass.
    decode_html_entities(&stripped)
}

fn decode_html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'&' {
            let max_end = (i + 40).min(n); // Leading zeros are legal: `&#0000124;`
            if let Some(semi_rel) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                let entity = &s[i + 1..i + 1 + semi_rel];
                let decoded = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    match entity {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some(' '),
                        "Tab" => Some('\t'),
                        "NewLine" => Some('\n'),
                        "vert" | "verbar" | "VerticalLine" => Some('|'),
                        "period" => Some('.'),
                        "colon" => Some(':'),
                        "semi" => Some(';'),
                        "comma" => Some(','),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        "lsqb" | "lbrack" => Some('['),
                        "rsqb" | "rbrack" => Some(']'),
                        "lcub" | "lbrace" => Some('{'),
                        "rcub" | "rbrace" => Some('}'),
                        "dollar" => Some('$'),
                        "equals" => Some('='),
                        "plus" => Some('+'),
                        "ast" | "midast" => Some('*'),
                        "lowbar" | "UnderBar" => Some('_'),
                        "grave" | "DiacriticalGrave" => Some('`'),
                        "Hat" => Some('^'),
                        "num" => Some('#'),
                        "percnt" => Some('%'),
                        "commat" => Some('@'),
                        "quest" => Some('?'),
                        "excl" => Some('!'),
                        _ => None,
                    }
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += semi_rel + 2;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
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

/// A backtick that can close an inline code span, and where its line begins.
struct SpanCloser {
    at: usize,
    line_start: usize,
}

/// Every backtick not followed by an alphanumeric character, in order. Spans never cross lines.
fn inline_span_closers(text: &str) -> Vec<SpanCloser> {
    let bytes = text.as_bytes();
    let mut line_start = 0usize;
    let mut closers = Vec::new();
    for (at, b) in bytes.iter().enumerate() {
        match b {
            b'\n' => line_start = at + 1,
            b'`' if !bytes.get(at + 1).is_some_and(u8::is_ascii_alphanumeric) => {
                closers.push(SpanCloser { at, line_start });
            }
            _ => {}
        }
    }
    closers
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

/// Lightweight probe used only to decide whether a non-fenced Markdown line should be handed
/// to the full `run_command_inspection` pipeline.
fn line_looks_like_command(line: &str) -> bool {
    // Strip common inline obfuscation characters for detection probing only (original line is kept).
    let mut probe = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '`' || ch == '^' {
            i += 1;
            continue;
        }
        if i + 1 < chars.len()
            && ((ch == '"' && chars[i + 1] == '"') || (ch == '\'' && chars[i + 1] == '\''))
        {
            i += 2;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() && chars[i + 1].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        probe.push(ch.to_ascii_lowercase());
        i += 1;
    }

    // `/bin/bash -c ...` is probed as `bash -c ...`
    let l = probe.trim();
    let first_end = l.find(char::is_whitespace).unwrap_or(l.len());
    let l = match l[..first_end].rfind('/') {
        Some(slash) if l.starts_with('/') => &l[slash + 1..],
        _ => l,
    };
    l.starts_with("iex ")
        || l.starts_with("iex(")
        || l.starts_with("irm ")
        || l.starts_with("iwr ")
        || l.starts_with("powershell")
        || l.starts_with("pwsh")
        || l.starts_with("curl ")
        || l.starts_with("wget ")
        || l.starts_with("mshta ")
        || l.starts_with("msiexec")
        || l.starts_with("certutil ")
        || l.starts_with("bitsadmin ")
        || l.starts_with("regsvr32 ")
        || l.starts_with("finger ")
        || l.starts_with("nslookup ")
        || l.starts_with("conhost")
        || l.starts_with("osascript ")
        || l.starts_with("cmd ")
        || l.starts_with("echo ")
        || l.starts_with("sudo ")
        || l.starts_with("doas ")
        || l.starts_with("nohup ")
        || l.starts_with("node -e")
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
        || l.contains("| sh")
        || l.contains("| bash")
        || l.contains("| zsh")
        || l.contains("|& ")
        || l.contains("| iex")
        || l.contains("-encodedcommand")
        || l.contains("-enc ")
}

fn has_word(lower: &str, word: &str) -> bool {
    let bytes = lower.as_bytes();
    let wlen = word.len();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(word) {
        let abs = pos + rel;
        let left_ok = abs == 0 || !is_word_byte(bytes[abs - 1]);
        let right_idx = abs + wlen;
        let right_ok = right_idx == bytes.len() || !is_word_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        pos = abs + 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn format_defanged_hosts(urls: &[ExtractedUrl]) -> String {
    let mut hosts: Vec<String> = Vec::new();
    for u in urls {
        let d = defang_host(&u.host);
        if !hosts.contains(&d) {
            hosts.push(d);
        }
    }
    hosts.join(", ")
}

fn describe_url_risks(urls: &[ExtractedUrl]) -> String {
    let mut tags = Vec::new();
    for u in urls {
        match u.classification {
            UrlClassification::RawIp => {
                if !tags.contains(&"raw IP address") {
                    tags.push("raw IP address");
                }
            }
            UrlClassification::UrlShortener => {
                if !tags.contains(&"URL shortener") {
                    tags.push("URL shortener");
                }
            }
            UrlClassification::PasteOrRawHost => {
                if !tags.contains(&"paste/raw file host") {
                    tags.push("paste/raw file host");
                }
            }
            UrlClassification::WebhookSink => {
                if !tags.contains(&"webhook/bot endpoint") {
                    tags.push("webhook/bot endpoint");
                }
            }
            UrlClassification::Untrusted | UrlClassification::Allowlisted => {}
        }
    }
    if tags.is_empty() {
        String::new()
    } else {
        format!(" targeting {}", tags.join(", "))
    }
}

fn build_plain_summary(
    severity: Severity,
    findings: &[Finding],
    urls: &[ExtractedUrl],
    obfuscations: &[ObfuscationKind],
) -> String {
    if findings.is_empty() {
        if !urls.is_empty()
            && urls
                .iter()
                .all(|u| u.classification == UrlClassification::Allowlisted)
        {
            return format!(
                "This command appears to be an official installer from {}.",
                format_defanged_hosts(urls)
            );
        }
        return "No suspicious download-and-execute patterns detected.".to_string();
    }

    let hosts = format_defanged_hosts(urls);
    if findings.iter().any(|f| f.rule == RuleId::R1) {
        if hosts.is_empty() {
            return "This command uses obfuscation to hide its intent, then downloads and runs remote code."
                .to_string();
        }
        return format!(
            "This command uses obfuscation to hide its intent, then downloads and runs code from {}.",
            hosts
        );
    }

    if findings
        .iter()
        .any(|f| f.rule == RuleId::R2 && f.severity >= Severity::High)
    {
        if hosts.is_empty() {
            return "This command decodes and runs a hidden PowerShell payload with high-risk actions."
                .to_string();
        }
        return format!(
            "This command decodes a hidden PowerShell payload and downloads/runs code from {}.",
            hosts
        );
    }

    if findings.iter().any(|f| f.rule == RuleId::R3) {
        let prefix = if findings.iter().any(|f| f.rule == RuleId::R4) {
            "Combined with copy-paste lure instructions, this command"
        } else {
            "This command"
        };
        if hosts.is_empty() {
            return format!(
                "{} downloads and runs code from an unverified source.",
                prefix
            );
        }
        return format!(
            "{} downloads and runs code from {} without verifying the source.",
            prefix, hosts
        );
    }

    if let Some(r5) = findings.iter().find(|f| f.rule == RuleId::R5) {
        return r5.summary.clone();
    }

    if let Some(first) = findings.first() {
        if severity >= Severity::Medium && !obfuscations.is_empty() {
            return first.summary.clone();
        }
        return first.summary.clone();
    }

    "No suspicious download-and-execute patterns detected.".to_string()
}

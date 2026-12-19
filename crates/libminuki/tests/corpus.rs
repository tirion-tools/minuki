use std::fs;
use std::path::PathBuf;

use libminuki::{RuleId, Severity, inspect, inspect_document};
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn parse_severity(s: &str) -> Severity {
    match s {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        other => panic!("unknown severity in corpus: {other}"),
    }
}

fn parse_rule(s: &str) -> RuleId {
    match s {
        "R1" => RuleId::R1,
        "R2" => RuleId::R2,
        "R3" => RuleId::R3,
        "R4" => RuleId::R4,
        "R5" => RuleId::R5,
        other => panic!("unknown rule in corpus: {other}"),
    }
}

#[test]
fn redteam_corpus_all_detected() {
    let path = workspace_root().join("corpus/redteam.json");
    let raw = fs::read_to_string(&path).expect("read corpus/redteam.json");
    let cases: Vec<Value> = serde_json::from_str(&raw).expect("parse redteam.json");
    assert!(cases.len() >= 25, "expected at least 25 red-team cases");

    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let mode = case["mode"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let min_sev = parse_severity(case["min_severity"].as_str().unwrap());
        let expected_rule = parse_rule(case["expected_rule"].as_str().unwrap());

        let report = if mode == "document" {
            inspect_document(input)
        } else {
            inspect(input)
        };

        assert!(
            report.severity >= min_sev,
            "[{id}] expected severity >= {min_sev}, got {} (summary: {:?}, deob: {:?}, obf: {:?}, findings: {:?})",
            report.severity,
            report.summary,
            report.deobfuscated,
            report.obfuscations,
            report.findings
        );

        assert!(
            report.has_rule(expected_rule),
            "[{id}] expected rule {expected_rule}, got findings: {:?} (deob: {:?}, urls: {:?})",
            report.findings,
            report.deobfuscated,
            report.extracted_urls
        );

        if let Some(host) = case["expected_host"].as_str() {
            assert!(
                report.extracted_urls.iter().any(|u| u.host == host),
                "[{id}] expected extracted host `{host}`, got {:?}",
                report.extracted_urls
            );
        }

        if let Some(needle) = case["expected_deobfuscated_contains"].as_str() {
            let haystack = format!(
                "{}\n{}",
                report.deobfuscated,
                report.decoded_payloads.join("\n")
            );
            assert!(
                haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()),
                "[{id}] expected deobfuscated output to contain `{needle}`, got `{haystack}`"
            );
        }
    }
}

#[test]
fn benign_corpus_zero_high_or_critical_false_positives() {
    let path = workspace_root().join("corpus/benign.json");
    let raw = fs::read_to_string(&path).expect("read corpus/benign.json");
    let cases: Vec<Value> = serde_json::from_str(&raw).expect("parse benign.json");
    assert!(cases.len() >= 25, "expected at least 25 benign cases");

    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let mode = case["mode"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();

        let report = if mode == "document" {
            inspect_document(input)
        } else {
            inspect(input)
        };

        let max_sev = case["max_severity"]
            .as_str()
            .map(parse_severity)
            .unwrap_or(Severity::Info);

        assert!(
            report.severity <= max_sev,
            "[{id}] FALSE POSITIVE: expected severity <= {max_sev}, got {} (summary: {:?}, findings: {:?}, obf: {:?}, urls: {:?})",
            report.severity,
            report.summary,
            report.findings,
            report.obfuscations,
            report.extracted_urls
        );
    }
}

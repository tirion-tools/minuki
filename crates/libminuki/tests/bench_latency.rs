use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use libminuki::{inspect, inspect_document};
use serde_json::Value;

fn load_all_corpus() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    let mut items = Vec::new();
    for file in ["corpus/redteam.json", "corpus/benign.json"] {
        let raw = fs::read_to_string(root.join(file)).expect("read corpus file");
        let parsed: Vec<Value> = serde_json::from_str(&raw).expect("parse corpus json");
        for v in parsed {
            items.push((
                v["mode"].as_str().unwrap().to_string(),
                v["input"].as_str().unwrap().to_string(),
            ));
        }
    }
    items
}

#[test]
fn latency_is_sub_millisecond_across_full_corpus() {
    let items = load_all_corpus();
    let rounds = if cfg!(debug_assertions) { 10 } else { 200 };
    let mut timings_us = Vec::with_capacity(items.len() * rounds);

    // Warmup
    for (mode, input) in &items {
        let _ = if mode == "document" {
            inspect_document(input)
        } else {
            inspect(input)
        };
    }

    for _ in 0..rounds {
        for (mode, input) in &items {
            let start = Instant::now();
            let report = if mode == "document" {
                inspect_document(input)
            } else {
                inspect(input)
            };
            std::hint::black_box(report);
            timings_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
        }
    }

    timings_us.sort_by(|a, b| a.total_cmp(b));
    let n = timings_us.len();
    let p50 = timings_us[n / 2];
    let p95 = timings_us[(n * 95) / 100];
    let p99 = timings_us[(n * 99) / 100];
    let max = timings_us[n - 1];

    eprintln!(
        "Latency over {} runs ({} corpus items, {}): p50={:.1}us p95={:.1}us p99={:.1}us max={:.1}us",
        n,
        items.len(),
        if cfg!(debug_assertions) { "debug" } else { "release" },
        p50,
        p95,
        p99,
        max
    );

    if !cfg!(debug_assertions) {
        assert!(
            p99 < 1_000.0,
            "expected release p99 < 1000 us (1 ms), got {p99:.1} us"
        );
    } else {
        // Even in debug mode, median should be well under 2 ms
        assert!(
            p50 < 2_000.0,
            "expected debug p50 < 2000 us, got {p50:.1} us"
        );
    }
}

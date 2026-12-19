use std::fs;
use std::path::PathBuf;

use criterion::{Criterion, criterion_group, criterion_main};
use libminuki::{inspect, inspect_document};
use serde_json::Value;

fn load_corpus(name: &str) -> Vec<(String, bool, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("corpus")
        .join(name);
    let raw = fs::read_to_string(path).expect("read corpus");
    let cases: Vec<Value> = serde_json::from_str(&raw).expect("parse corpus");
    cases
        .into_iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_string(),
                c["mode"].as_str().unwrap() == "document",
                c["input"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn bench_corpus(c: &mut Criterion) {
    let mut items = load_corpus("redteam.json");
    items.extend(load_corpus("benign.json"));

    c.bench_function("full_corpus_pass", |b| {
        b.iter(|| {
            for (_, is_doc, input) in &items {
                if *is_doc {
                    std::hint::black_box(inspect_document(input));
                } else {
                    std::hint::black_box(inspect(input));
                }
            }
        });
    });

    c.bench_function("single_issue5_clickfix", |b| {
        let sample = r#"iex (irm ("sy{0}log.{1}" -f "s","example"))"#;
        b.iter(|| std::hint::black_box(inspect(sample)));
    });
}

criterion_group!(benches, bench_corpus);
criterion_main!(benches);

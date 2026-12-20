use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Instant;

use flate2::read::GzDecoder;
use libminuki::{InspectConfig, Severity};
use minuki_sandbox::{GuestKind, SandboxConfig, Termination, inspect_with_sandbox};

#[test]
#[ignore]
fn sweep_cached_gh_archive_slices_with_tier2_wasm() {
    let dir = std::env::var("MINUKI_GH_CACHE_DIR").unwrap_or_else(|_| {
        "/home/arun/.gemini/antigravity-cli/brain/661b9808-6fe0-41e9-a440-5eee411a7640/scratch/val-cache".to_string()
    });
    let slices = ["gharchive-2025-01-15-15.json.gz", "gharchive-2025-02-15-15.json.gz"];
    let icfg = InspectConfig::document();
    let scfg = SandboxConfig::default();

    for slice in slices {
        let path = Path::new(&dir).join(slice);
        if !path.exists() {
            println!("Skipping missing slice {}", path.display());
            continue;
        }
        let started = Instant::now();
        let file = File::open(&path).expect("open slice");
        let reader = BufReader::new(GzDecoder::new(file));

        let mut total = 0usize;
        let mut posix_runs = 0usize;
        let mut js_runs = 0usize;
        let mut traps = 0usize;
        let mut upgrades = 0usize;
        let mut high = 0usize;
        let mut crit = 0usize;
        let mut max_us = 0u64;

        for line in reader.lines() {
            let Ok(l) = line else { continue };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) else { continue };
            let body = v
                .pointer("/payload/comment/body")
                .or_else(|| v.pointer("/payload/issue/body"))
                .or_else(|| v.pointer("/payload/pull_request/body"))
                .and_then(|b| b.as_str());
            let Some(body) = body else { continue };
            if body.is_empty() {
                continue;
            }
            total += 1;

            let t1 = libminuki::inspect_with_config(body, &icfg);
            let t0 = Instant::now();
            let (t2, traces) = inspect_with_sandbox(body, &icfg, &scfg);
            let dt = t0.elapsed().as_micros() as u64;
            if dt > max_us {
                max_us = dt;
            }

            for tr in &traces {
                match tr.guest {
                    GuestKind::Posix => posix_runs += 1,
                    GuestKind::JavaScript => js_runs += 1,
                }
                if matches!(
                    tr.termination,
                    Termination::FuelExhausted | Termination::MemoryLimitExceeded | Termination::Trapped(_)
                ) {
                    traps += 1;
                }
            }

            if t2.verdict != t1.verdict || t2.severity != t1.severity {
                upgrades += 1;
                let repo = v.pointer("/repo/name").and_then(|r| r.as_str()).unwrap_or("?");
                println!(
                    "  [CHANGE] {repo}: {:?}/{:?} -> {:?}/{:?} | {}",
                    t1.verdict, t1.severity, t2.verdict, t2.severity, t2.summary
                );
            }
            match t2.severity {
                Severity::High => high += 1,
                Severity::Critical => crit += 1,
                _ => {}
            }
        }

        println!(
            "=== {slice}: {total} comments in {:.2}s | posix_runs={posix_runs} js_runs={js_runs} traps={traps} changes={upgrades} high={high} crit={crit} max_comment_ms={:.1} ===",
            started.elapsed().as_secs_f64(),
            max_us as f64 / 1000.0
        );
        assert_eq!(
            verdict_fp_check(crit),
            true,
            "unexpected critical spike on {slice}"
        );
    }
}

fn verdict_fp_check(crit: usize) -> bool {
    // Expect at most 2 criticals across a full GH Archive slice (known real hidden-window snippet)
    crit <= 2
}

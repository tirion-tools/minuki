# Changelog

All notable changes to Minuki are documented here.

## v0.1.0 — Clean Behavior-Engine Reboot

Architectural reboot replacing overlapping regex/string-stripping passes with a single 5-stage `tree-sitter` + Effect/Dataflow IR engine on 100% stable Rust:

- **5-stage `libminuki` behavior engine (`Display → Parse → Static Eval → BehaviorGraph → Decide`):**
  - Replaced legacy `prefilter.rs`, `document.rs`, `deobfuscate.rs`, `chain.rs`, `installer.rs`, and `rules.rs` with CommonMark/HTML5 Display rendering (`display.rs`), bounded `tree-sitter` Bash/PowerShell/JavaScript + `cmd.exe` parsing (`parse/`), bounded AST static evaluation with pure-Rust `flate2` `GzipStream`/`DeflateStream` decompression (`lower/`), linked `BehaviorGraph` IR (`ir.rs`), and link-only decisions (`decide.rs`).
  - Added orthogonal `Verdict::{Clean, Uncertain, Suspicious, Alarm}` and structured `Uncertainty` diagnostics (`ParseTimeout`, `EvalBudgetExceeded`, `InputTruncated`, `UndecodableEncodedPayload`, `UnresolvedDynamicTarget`).
  - Scoped invisible Unicode detection to ASCII-wedged positions so emoji ZWJ and Persian/Arabic ZWNJ prose never escalate clean installers, and unfolded Unicode modifier/compatibility CLI flags (`msiexec.exe -Q /paᶜKᵃGe`) and single-letter Cyrillic/Greek Windows switches (`/і`, `/с`).
  - Added scoped custom installer allowlisting (`InspectConfig::extra_allowlist`, `--allow-domain`, Action `allow-domains`) for owned HTTPS domains and repository paths (`raw.githubusercontent.com/owner/repo`, `github.com/owner/repo/releases`), rejecting bare shared hosts, commit hashes, PR refs, comment attachments, and HTTP downgrades.
  - Added password-protected archive lure detection (`lures.rs`, `Suspicious`/`R4`, report-only in GitHub Shield) requiring both an untrusted archive/file-host download URL and an explicit password cue in the same comment.
  - Made JavaScript AST unfolding a default-on Cargo feature (`js`) so offline shell-only consumers can opt out via `--no-default-features`.
  - Guarded `tree-sitter-bash` against non-Latin-1 code points after `{` (`scanner.c` `isdigit` UB).
- **Single stable-Rust `minuki-cli` + GitHub Actor-Substance Policy:**
  - Retired the nightly-only `minusone` sidecar (`minusone_pass.rs`); PowerShell `GzipStream`, `ForEach-Object` hex/XOR, and JavaScript `child_process` unfolding now run natively in `libminuki` on stable Rust in one release binary (`minuki-linux-x86_64`).
  - Added `reputation.rs` (`GITHUB_TOKEN`-safe REST lookups firing only on flagged non-maintainer events, degrading safely to `Unknown` on API errors, zero persistence) and `policy.rs` (`Verdict × ActorProfile` moderation policy table).
- **Verification:**
  - Metamorphic variation suite (`tests/variations.rs`): `0 / 8,200` failed (including `0` harmless-pair false positives and intra-command flag variations).
  - Release latency across 151 corpus items (`30,200` runs): `p50 ~ 65 µs`, `p99 ~ 480 µs` (`< 1 ms` CI gate).
  - Pre-release dataset validation across two independent GH Archive hours (`2025-01-15-15` with `21,362` comments and held-out `2025-02-15-15` with `11,471` comments): `0` errors and `0` unexplained false positives (`32,833` total comments), `25/25` synthetic obfuscation/WAF/GzipStream/JS cases, and `6/6` sanitized MIT Atomic Red Team templates.

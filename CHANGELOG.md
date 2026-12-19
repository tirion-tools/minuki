# Changelog

All notable changes to Minuki are documented here.

## v0.5.2 — 2026-12-19

- Fixed document-mode Unicode obfuscation (`Homoglyph`, `BidiOverride`, `InvisibleUnicode`, `FullwidthAscii`) not upgrading untrusted `High` findings to `Critical` (`R1`), while keeping allowlisted official installers quiet.
- Added GitHub Marketplace branding and metadata in `action.yml`, SLSA build provenance attestations in `release.yml`, `SECURITY.md`, `CHANGELOG.md`, and a complete Marketplace Quick Start in `README.md`.

## v0.5.1 — 2026-12-19

- Caught plain-text two-step download-and-execute commands written outside code blocks (`curl ... -o a` followed by `bash a`, `./a`, `.\a.exe`, etc.).
- Added `pull_request` / `pull_request_target` (close + lock spam PR) and `pull_request_review` (GraphQL minimize spam review) support to `minuki github-check`.
- Updated `rustls` to `0.23.49`.

## v0.5.0 — 2026-12-19

- Replaced hand-rolled Markdown, HTML, URL/PSL, Unicode confusable/NFKC, and Base64 parsers in `libminuki` with vetted pure-Rust crates (`pulldown-cmark`, `html5gum`, `url`, `psl`, `unicode-security`, `unicode-normalization`, `base64`), keeping `#![forbid(unsafe_code)]` and zero C/FFI dependencies.
- Added optional bounded Airbus CERT `minusone` AST deobfuscation (PowerShell + JavaScript, including `GzipStream`/`DeflateStream`) to the ephemeral GitHub Action binary (`minuki-action-linux-x86_64`).
- Fixed wrapped download detection, non-canonical Base64 trailing bits, undecodable executed Base64 literals, NFKC/CJK false positives, HTML regex redirect tracking, and quadratic `>` redirection DoS.
- Aligned `minuki github-check` CLI defaults with the Action (`minimize`, no auto-block by default).
- Added `proptest` invariants, Criterion benchmarks, nightly 256 KiB `cargo-fuzz`, and pre-release GH Archive + sanitized Atomic Red Team validation (`scripts/release_validate.py`).

## v0.4.0 — 2026-12-19

- Linearized remaining quadratic passes in `deobfuscate.rs`, added cross-code-block filename tracking, Markdown bold-split and unclosed `<pre>` extraction, and enforced strict `Info` severity on benign corpus entries.

## v0.3.1 — 2026-12-19

- Added `chain.rs` filename-tracked download-then-execute chains to eliminate false alarms on Dockerfiles, CI YAML, setup guides, and tracebacks while closing execution wrapper gaps.

## v0.3.0 — 2026-12-19

- Hardened scanner against 64 KiB backtick stalls and snippet/size truncation bypasses, tightened installer allowlist normalization, scoped R5 credential rules, and added HTML `<pre>`/entity extraction.

## v0.2.0 — 2026-12-18

- Added FileFix Explorer lures, CrashFix (`finger.exe`), DNS-TXT cradles, headless `conhost`, macOS AMOS (`osascript`/quarantine stripping), `iex`-free PowerShell (`[ScriptBlock]::Create`, wildcard `gcm`), and public WebDAV UNC execution.

## v0.1.0 — 2026-12-18

- Initial release of `libminuki`, `minuki-cli`, and the GitHub Repo Shield Action.

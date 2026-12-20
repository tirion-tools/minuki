# Roadmap

## Shipped (`v0.1.0` Behavior Engine Reboot)

- **5-stage `tree-sitter` + Effect/Dataflow IR engine (`libminuki`):** `#![forbid(unsafe_code)]`, 100% stable Rust, zero network calls, CommonMark (`pulldown-cmark`) + HTML5 (`html5gum`) + ASCII-scoped Unicode Display stage, `tree-sitter` Bash/PowerShell/JavaScript (opt-out `js` feature) + pure-Rust `cmd.exe` parsing, bounded AST static evaluation with pure-Rust `flate2` `GzipStream`/`DeflateStream` decompression, linked `BehaviorGraph` IR, `Verdict::{Clean, Uncertain, Suspicious, Alarm}`, and password-protected archive lure detection.
- **CLI & GitHub Repo Shield Action (`minuki-cli`, `action.yml`):**
  - Single stable-Rust Linux binary (`minuki-linux-x86_64`) with SHA-256 verification and SLSA build provenance attestations.
  - Drop-in GitHub Action covering `issues`, `issue_comment`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `discussion`, and `discussion_comment`.
  - GitHub REST actor-substance reputation (flagged non-maintainer events only, zero persistence, fail-open to `Unknown`) paired with a unified `Verdict × ActorProfile` policy table.
- **Continuous verification:** `8,200`-case metamorphic variation suite (`0` failures), `proptest` invariants, `< 1 ms` release latency gate, nightly `cargo-fuzz`, daily upstream threat watch (`SigmaHQ`, `LOLBAS`, `LOOBins`, `GTFOBins`, `OWASP CRS 932`, `Unit 42`, `Threatray`), and pre-release validation against GH Archive slices + sanitized MIT Atomic Red Team templates.

## Planned

### Optional Tier 2: Wasm Honey-Sandbox (Behind `Verdict::Uncertain`)
- Deterministic, zero-network Wasmtime honey-emulator for the rare `< 0.1%` of flagged snippets that exceed static evaluation bounds (`Verdict::Uncertain`), logging attempted `Fetch`/`Write`/`Run` calls against mocked filesystem and network shims with a 50 ms fuel limit.

### Desktop Clipboard & Terminal Guard (`minuki-desktop`)
- Event-driven Windows tray utility (`AddClipboardFormatListener` / `WM_CLIPBOARDUPDATE`): 100% offline, auto-quarantine + plain-language alert on `Alarm` payloads.
- Linux clipboard daemon (Wayland data-control and X11 `XFixes`) with native desktop notifications.
- Optional PowerShell (`PSReadLine`) and Bash/Zsh pre-exec hooks calling `minuki check --stdin`.

### Sub-Second GitHub App & Ecosystem Integrations
- Lightweight Rust webhook service (`minuki-app`) reacting in `< 1 s` across GitHub organizations.
- Offline email client integration (via `libminuki` with `--no-default-features`) to score ClickFix and copy-paste command lures in incoming mail.

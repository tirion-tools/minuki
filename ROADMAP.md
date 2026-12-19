# Roadmap

## Shipped (`v0.1.0` – `v0.5.3`)

- **Pure-Rust core (`libminuki`):** `#![forbid(unsafe_code)]`, zero C/FFI, standard pure-Rust parsers (`pulldown-cmark`, `html5gum`, `url`, `psl`, `unicode-security`, `unicode-normalization`, `base64`), filename-tracked multi-step chains (`chain.rs`), static PowerShell/POSIX/`cmd`/macOS/LOLBin/WAF deobfuscation, and allowlist verification.
- **CLI & GitHub Repo Shield Action (`minuki-cli`, `action.yml`):**
  - Drop-in GitHub Action covering `issues`, `issue_comment`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `discussion`, and `discussion_comment`.
  - Safe defaults (`minimize`, no auto-block), opt-in deletion and org/user blocking (`MINUKI_BLOCK_TOKEN`), maintainer bypass, and defanged IOC / Trust & Safety job summaries.
  - Optional bounded Airbus CERT `minusone` AST pass (PowerShell + JavaScript, including `GzipStream`/`DeflateStream`) in the Action binary, with SHA-256 checksum verification and SLSA build provenance attestations.
- **Continuous verification:** `proptest` invariants, Criterion benchmarks (`< 1 ms` p99 gate), nightly 256 KiB `cargo-fuzz`, daily upstream threat watch (`SigmaHQ`, `LOLBAS`, `LOOBins`, `GTFOBins`, `OWASP CRS 932`), and pre-release validation against 21,362 GH Archive comments plus sanitized MIT Atomic Red Team templates.

## Planned

### Desktop Clipboard & Terminal Guard (`minuki-desktop`)
- Event-driven Windows tray utility (`AddClipboardFormatListener` / `WM_CLIPBOARDUPDATE`): 100% offline, auto-quarantine + plain-language alert on `Critical` payloads, signed installer.
- Linux clipboard daemon (Wayland data-control and X11 `XFixes`) with native desktop notifications.
- Optional PowerShell (`PSReadLine`) and Bash/Zsh pre-exec hooks calling `minuki check --stdin`.

### Sub-Second GitHub App & Ecosystem Integrations
- Lightweight Rust webhook service (`minuki-app`) reacting in `< 1 s` across GitHub organizations.
- Email client integration (including Graphein) to score ClickFix / copy-paste command lures in incoming messages.

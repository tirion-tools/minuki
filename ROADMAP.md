# Roadmap

## Shipped (`v0.4.0` Sandboxed Signed Updater & Native Installers)

- **Sandboxed signed updater (`minuki update` / `minuki install-updater`):** Ed25519-signed release manifests verified in pure Rust (`ring`, `#![forbid(unsafe_code)]`, zero new deps) with anti-rollback SemVer checks, HTTPS GitHub host allowlisting, symlink refusal, atomic swap + rollback, `.deb`-aware verification, and hardened weekly `systemd --user` / Windows Task Scheduler checks — while `minuki-guard` stays 100% offline (`PrivateNetwork=yes`).
- **Native Ubuntu `.deb` & Windows `.exe` installers:** Automated `minuki_<ver>_amd64.deb` and user-scope Inno Setup `minuki-<ver>-windows-x86_64-setup.exe` published on every release with SHA-256, Ed25519 manifest signatures, and SLSA build provenance attestations.

## Shipped (`v0.3.0` Desktop Clipboard & Shell Protection)

- **Installable Desktop Clipboard Guard (`minuki-guard`):** 100% offline, event-driven Linux (X11 `x11rb` XFixes + Wayland `data-control`, `systemd --user` with `PrivateNetwork=yes`) and Windows (`AddClipboardFormatListener` + `Shell_NotifyIconW` tray + user-scope Inno Setup `.iss`) clipboard guard with password-manager exclusions, automatic quarantine + timed restore, POSIX-only Wasm sandbox support, and SLSA-attested Linux + Windows release binaries.
- **Shell `Enter`-Key Pre-Exec Hooks (`minuki install-hooks`):** Idempotent Bash (`\C-m` + `\C-j`), Zsh, Fish, and PowerShell (`PSReadLine`) pre-exec hooks checking pasted commands in `~1.5 ms` p50 before execution.

## Shipped (`v0.2.0` Tier 2 Wasm Honey-Sandbox)

- **Air-gapped Wasm honey-sandbox (`minuki-sandbox`, optional `--features sandbox` in `minuki-cli`, zero Wasm in `libminuki`):** pure-Rust `wasmi` interpreter (`#![forbid(unsafe_code)]`, zero JIT, zero host network/FS, fuel + linear memory + host-heap caps, per-invocation nonced taint tracking) with source-built `wasm32-wasip1` POSIX honey-shell (`brush-parser`, 309 KB) and ES2024 JS honey-VM (`boa_engine`, 2.8 MB). Validated across `61,353` real GitHub comments with `0` new High/Critical false positives and `max_comment_ms = 226 ms`.

## Shipped (`v0.1.0` Behavior Engine Reboot)

- **5-stage `tree-sitter` + Effect/Dataflow IR engine (`libminuki`):** `#![forbid(unsafe_code)]`, 100% stable Rust, zero network calls, CommonMark (`pulldown-cmark`) + HTML5 (`html5gum`) + ASCII-scoped Unicode Display stage, `tree-sitter` Bash/PowerShell/JavaScript (opt-out `js` feature) + pure-Rust `cmd.exe` parsing, bounded AST static evaluation with pure-Rust `flate2` `GzipStream`/`DeflateStream` decompression, linked `BehaviorGraph` IR, `Verdict::{Clean, Uncertain, Suspicious, Alarm}`, and password-protected archive lure detection.
- **CLI & GitHub Repo Shield Action (`minuki-cli`, `action.yml`):**
  - Single stable-Rust Linux binary (`minuki-linux-x86_64`) with SHA-256 verification and SLSA build provenance attestations.
  - Drop-in GitHub Action covering `issues`, `issue_comment`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `discussion`, and `discussion_comment`.
  - GitHub REST actor-substance reputation (flagged non-maintainer events only, zero persistence, fail-open to `Unknown`) paired with a unified `Verdict × ActorProfile` policy table.
- **Continuous verification:** `8,200`-case metamorphic variation suite (`0` failures), `proptest` invariants, `< 1 ms` release latency gate, nightly `cargo-fuzz`, daily upstream threat watch (`SigmaHQ`, `LOLBAS`, `LOOBins`, `GTFOBins`, `OWASP CRS 932`, `Unit 42`, `Threatray`), and pre-release validation against GH Archive slices + sanitized MIT Atomic Red Team templates.

## Planned

### Sub-Second GitHub App & Ecosystem Integrations
- Lightweight Rust webhook service (`minuki-app`) reacting in `< 1 s` across GitHub organizations.
- macOS (`NSPasteboard` menu-bar guard + `.pkg`/Homebrew tap) and GNOME Wayland desktop extension.
- Offline email client integration (via `libminuki` with `--no-default-features`) to score ClickFix and copy-paste command lures in incoming mail.

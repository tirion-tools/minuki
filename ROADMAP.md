# Roadmap

## Phase 0 — `libminuki` Core + CLI + Red-Team Corpus
- Initialize Rust workspace (`crates/libminuki`, `crates/minuki-cli`).
- Implement Unicode/invisible stripper, PowerShell/POSIX/`cmd` lexers, static deobfuscation passes (including `-f` format strings, backticks, Base64/UTF-16LE, char joins, variable folding, `curl|sh`, LOLBins), and rule scorer.
- Build synthetic red-team corpus (obfuscated infostealer/ClickFix patterns including the exact Issue #5 pattern) and benign developer false-positive corpus.
- Add `cargo-fuzz` target + `< 1 ms` latency benchmark.

## Phase 1 — GitHub Action Shield (Live on `tirion-tools/*`)
- Package `minuki-cli` for GitHub Actions (`minuki github-check` reading `GITHUB_EVENT_PATH`).
- Support comment deletion / GraphQL `minimizeComment(SPAM)`, org/repo user blocking, maintainer bypass, and IOC summary output.
- Deploy `.github/workflows/minuki.yml` on `tirion-tools/graphein` and `tirion-tools/graphein-tests` immediately.
- Test end-to-end against synthetic fixture webhook payloads (zero false positives on real historical comments from `graphein` issues/PRs).

## Phase 2 — Desktop Clipboard & ClickFix Guard (`minuki-desktop`)
- Windows tray app (`WM_CLIPBOARDUPDATE` via `AddClipboardFormatListener`): `< 5 MB` RAM, 100% offline, auto-quarantine + calm plain-language alert on `Critical` payloads, signed MSI installer.
- Linux daemon (`XFixes` X11 + Wayland data-control) + desktop notification / dialog.
- Optional PowerShell (`PSReadLine`) and `bash`/`zsh` pre-exec hooks.
- Test on Windows 11 2GB toaster VM and Linux (X11 + Wayland) with real clipboard copy/paste flows.

## Phase 3 — Sub-Second GitHub App + Graphein Integration
- Lightweight Rust webhook service (`minuki-app`) reacting in `< 1 s` across entire GitHub orgs with opt-in shared IOC feed.
- Wire `libminuki` into Graphein's `mail-signals` crate to detect ClickFix / copy-paste-command lures in incoming emails.

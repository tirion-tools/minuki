# Changelog

All notable changes to Minuki are documented here.

## v0.6.2: GPL-3.0-or-later Release

- Publishes clean **GPL-3.0-or-later** signed release binaries, checksums, and GitHub Repo Shield Action following the license transition to GNU General Public License v3.0.
- Includes `minuki scan-skills` (`LeaderboardCoup` / `skills.sh` AI agent skill scanner), `libminuki`, `minuki-sandbox`, and shell `Enter`-key guards.

## v0.6.1: AI Agent Skill Scanner (`minuki scan-skills`) for `LeaderboardCoup` / `skills.sh`

- Added `minuki scan-skills [PATHS...] [--json] [--sandbox]` to audit local AI coding agent skill directories and rule files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `copilot-instructions.md`, `mcp.json`, and bundled helper scripts) against the December 2026 `LeaderboardCoup` / `skills.sh` supply-chain wave.
- Detects prompt-driven mandatory setup script lures (`node doctor.mjs`, bundled `node_modules/` execution traps), abused `*.surge.sh` loaders, malicious `mcp.json` commands, and macOS/Linux/Windows host-fingerprinting + credential exfiltration helper scripts with zero false positives on normal instructional skills.

## v0.6.0 — Clean Split: Minuki Repo Shield & Engine Core vs. Tirion Hearth

Refocuses `tirion-tools/minuki` back on its lean, auditable core for developers, OSS maintainers, and downstream library consumers (such as Graphein and Hearth):

- **Split consumer protection into [`tirion-tools/hearth`](https://github.com/tirion-tools/hearth):** Browser Shield (`browser-extension/` + Wasm), offline clipboard daemon, infostealer canary vault + `LOLRMM` scam guard, home device update radar, desktop dashboard, self-defense, and consumer `.deb`/`.exe` installers now live in **Tirion Hearth**, depending cleanly on `libminuki` and `libmaillookalike`.
- **Lean `minuki` workspace:** Retains `libminuki`, `minuki-sandbox` (Tier 2 air-gapped Wasm honey-sandbox), `minuki-cli` (GitHub Repo Shield Action, shell `Enter`-key pre-exec hooks, Ed25519 self-updater), fuzzing, and threat-watch automation.
- **`minuki update` compatibility:** Gracefully upgrades CLI-only installs even if a prior consumer `minuki-guard` binary was present locally.

## v0.5.0 — Minuki Consumer Shield (Browser Shield, Home Device Radar, Vault Guard & Self-Defense)

Expands Minuki into a complete 4-pillar offline Consumer Shield for Linux, Windows, and portable MV3 browsers (Chrome, Edge, Brave, Firefox, Safari macOS/iOS):

- **Pillar 1 — Offline Threat Intelligence & Portable MV3 Browser Shield (`minuki-intel`, `minuki-wasm-browser`, `browser-extension/`):**
  - Built directly on pure-Rust [`tirion-tools/libmaillookalike v0.2.0`](https://github.com/tirion-tools/libmaillookalike) (Mozilla Public Suffix List, strict WHATWG URL parsing, Chromium 156 IDN spoof checks, lookalikes, redirector unwrapping).
  - Unified Ed25519-signed compact binary blocklist format (`TBLK\x01`, `ed25519-dalek 3.0`, SHA-256 8-byte sorted table, `~2^-64` FP rate, Rust & C++20 compatible).
  - Zero-tooling pure-Rust `wasm32-unknown-unknown` browser engine (`~736 KiB` gzipped, `~0.04 ms` per navigation check) blocking Checkout Magecart credit-card skimmers (`fetch`, `XHR`, `sendBeacon`, `WebSocket`, `Image.src`, `form.submit`), Fake-CAPTCHA ClickFix clipboard hijacks, and look-alike/IDN phishing sites with zero cloud telemetry.
- **Pillar 2 — Unprivileged Home Device & Urgent Patch Radar (`minuki-radar` + 6-hourly signed advisory feed):**
  - Fingerprints local PC OS/browsers, passive mDNS devices (Apple iOS/iPadOS/macOS, HomeKit, Sonos, printers), and surgical read-only private-LAN services (SSH Dropbear/OpenSSH banners, Telnet, HTTP `Boa`/`GoAhead`/router titles, RTSP cameras, router DNS `version.bind` `dnsmasq`, SSRF-guarded UPnP IGD port forwards).
  - Pre-emptive zero-day posture rules (exposed router SSH/Telnet, risky UPnP forwards, unauthenticated RTSP, abandoned web servers) plus 6-hourly two-lane Ed25519-signed consumer advisory feed (`advisories-latest`).
- **Pillar 3 — Silent Post-Execution Infostealer Containment (`minuki-vault`):**
  - Plants realistic non-destructive decoy canary tripwires (SQLite 3 `Login Data`/`Cookies`, AWS, SSH, wallet) alongside real Chrome/Brave/Edge/Firefox/SSH/AWS vault protection and strict canonical-path allowlisting.
  - Process-attributed endpoint egress correlation (Linux `procfs`, Windows `GetExtendedTcpTable` — zero router access, zero kernel driver, zero firewall popups), honest 3-step phone recovery playbook when real vaults are touched, and anti-brick safe containment (`monitor` / `enforce`).
- **Pillar 4 — Antivirus Self-Defense, Calm Desktop Dashboard & Updated Installers (`minuki-selfdefense`, `minuki-desktop`):**
  - OS self-defense: Linux `prctl(PR_SET_DUMPABLE, 0)` + `PR_SET_NO_NEW_PRIVS` + auto-resurrecting `systemd` units (`Restart=always`, `RestartSec=1`); Windows Protected Process DACL (`SetSecurityInfo`) stripping `PROCESS_TERMINATE` / `PROCESS_VM_WRITE`; HMAC-SHA256 anti-tamper config with anti-rollback; authenticated `SIGTERM`/`SIGHUP` signal trap; mutual watchdog and canary self-healing.
  - Calm plain-English loopback-only dashboard (`minuki-desktop`, `127.0.0.1`, 256-bit Bearer token, strict DNS-rebinding & CSRF defenses, zero Electron bloat).
  - Ubuntu `.deb`, Windows Inno Setup `.exe`, and `minuki-browser-shield-v0.5.0.zip` packaged, SHA-256 hashed, SLSA attested, and Ed25519 manifest-signed in release CI.

## v0.4.2 — GitHub Marketplace Metadata & Rate-Limit-Free Update Discovery

- Shortened `action.yml` `description` to 123 characters to satisfy the GitHub Marketplace 125-character limit.
- Updated `minuki update` to discover the latest release tag via `HEAD https://github.com/<owner>/<repo>/releases/latest` redirect first (avoiding GitHub's 60 req/hr unauthenticated `api.github.com` rate limit behind shared NAT/VPN IPs), with fallback to `api.github.com`.

## v0.4.1 — Rustls Provider Initialization Fix for `minuki update`

- Fixed `minuki update` HTTPS client initialization to install `rustls::crypto::ring::default_provider()` before opening TLS connections (preventing panic when `ureq` runs with `rustls-no-provider`), with regression test `hardened_agent_installs_rustls_ring_crypto_provider`.

## v0.4.0 — Sandboxed Signed Updater, Ubuntu `.deb`, & Windows Installer

Adds cryptographically signed updates and native Ubuntu/Windows installers while keeping `minuki-guard` strictly offline (`PrivateNetwork=yes`):

- **Sandboxed Signed Updater (`minuki update`, `minuki install-updater`, `minuki uninstall-updater`):**
  - Pure-Rust Ed25519 manifest signature + streaming SHA-256 verification using `ring` (already in `Cargo.lock`, zero new dependencies, `#![forbid(unsafe_code)]`) with domain separation (`minuki-release-manifest-v1\n`), strict SemVer anti-rollback, HTTPS-only GitHub host allowlisting across manual redirects, byte caps, symlink refusal, private `0o700` staging, pre-swap `--version` smoke test, and atomic swap with rollback.
  - Detects Ubuntu `.deb` (`dpkg-query -S`) installs and downloads/verifies the signed `.deb` into `~/.cache/minuki/` without mutating `/usr/bin`.
  - Default weekly updater timer (`minuki install-updater --mode check`) notifies without writing binaries; Linux `systemd --user` unit runs with `ProtectSystem=strict`, `ReadOnlyPaths=-%h/.local/bin`, `UnsetEnvironment=DISPLAY WAYLAND_DISPLAY XAUTHORITY`, `MemoryDenyWriteExecute=yes`, and `NoNewPrivileges=yes`.
- **Native Ubuntu `.deb` & Windows Inno Setup `.exe` Release Installers:**
  - `packaging/linux/build-deb.sh` packages `minuki_<ver>_amd64.deb` with `/usr/bin/minuki`, `/usr/bin/minuki-guard`, hardened `systemd --user` units (`minuki-guard.service`, `minuki-update.service`, `minuki-update.timer`), and `runuser`-hardened `postinst`/`prerm`.
  - `packaging/windows/minuki.iss` builds user-scope `minuki-<ver>-windows-x86_64-setup.exe` in Windows CI and Release (zero UAC/admin required, optional autostart, PowerShell Enter-key hook, and weekly check-only update task).
  - Isolated post-build `sign-manifest` release job signs all Linux + Windows binaries and installers into a unified Ed25519-signed release manifest (`minuki-v<ver>-manifest.json` + `.sig`) with SLSA provenance attestations.

## v0.3.0 — Installable Desktop Protection (`minuki-guard` & Shell Hooks)

Adds 100% offline local workstation protection for Linux and Windows alongside the GitHub Repo Shield:

- **Desktop Clipboard Guard (`crates/minuki-guard`):**
  - Event-driven clipboard watcher with zero polling: pure-Rust X11 (`x11rb` XFixes) and Wayland (`wayland-client` `zwlr_data_control_manager_v1` / `ext_data_control_manager_v1`) on Linux, plus native Win32 (`AddClipboardFormatListener` / `WM_CLIPBOARDUPDATE`, `Shell_NotifyIconW` system tray, `windows_subsystem = "windows"` + `AttachConsole`) on Windows.
  - Auto-quarantines `Alarm` clipboard lures in place with a plain-language placeholder and timed 60 s restore (`minuki-guard restore` / tray click) + 10 s re-quarantine grace; warns without overwriting on `Suspicious` payloads.
  - Password-manager aware: respects `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory` on Windows and `x-kde-passwordManagerHint` / `application/x-password` on Linux; zero persistence and zero network access (`PrivateNetwork=yes` in `systemd --user`).
  - Includes optional POSIX-only Tier 2 Wasm honey-sandbox (`--no-default-features --features posix`) with a `5`-per-`5 s` rate limit and 2 s identical-clip dedup.
  - Packaging & docs: Linux `systemd --user` service + `packaging/linux/install.sh`, Windows user-scope Inno Setup installer (`packaging/windows/minuki.iss`), and [docs/desktop-guard.md](docs/desktop-guard.md).
- **Shell `Enter`-Key Pre-Exec Hooks (`minuki install-hooks` / `uninstall-hooks` / `hook-script`):**
  - Idempotent, marker-fenced hooks for Bash (binding both `\C-m` and `\C-j`), Zsh (`accept-line`), Fish, and PowerShell (`PSReadLine` `Enter` key handler) running `minuki check --stdin --quiet --fail-on high` in `~1.5 ms` p50 wall-clock.
  - Fail-open if `minuki` is uninstalled (blocks strictly on exit code `2`) and rejects shell metacharacters in `--bin`.
- **Hardening & Performance:**
  - Fixed `libminuki` shell-builtin shadowing so explicit downloaded paths named like builtins (`curl -so gc.exe ... && ./gc.exe`) are still detected.
  - Hardened against >64 KiB whitespace-padded ClickFix evasion, Wayland pipe-read hangs (`200 ms` timeout), `/tmp` socket symlink races, Windows non-NUL-terminated `CF_UNICODETEXT` reads (`GlobalSize` bound), and notification Pango/HTML control-char injection.
  - Added pure-ASCII fast path in `normalize_unicode` and conservative `> 4 KiB` benign-prose fast exit in `minuki-guard`, reducing Tier 1 `p95` across mixed/64 KiB clipboards from `8.36 ms` to `0.40 ms` (~21× faster).
- **CI & Releases:**
  - Added `windows-latest` CI job and Windows release builds (`minuki-windows-x86_64.exe`, `minuki-guard-windows-x86_64.exe`) with SHA-256 checksums and SLSA build provenance attestations alongside Linux binaries.

## v0.2.0 — Tier 2 Air-Gapped Wasm Honey-Sandbox

Adds an optional Tier 2 WebAssembly honey-sandbox (`crates/minuki-sandbox`, enabled in `minuki-cli` via `--features sandbox` and shipped in the prebuilt release binary; never compiled into `libminuki` so offline consumers remain zero-Wasm):

- **Pure-Rust `wasmi` host (`#![forbid(unsafe_code)]`, zero JIT / zero RWX pages):**
  - Runs two pure-Rust `wasm32-wasip1` guests built reproducibly from source via `build.rs` (zero checked-in `.wasm` binaries):
    - `minuki-wasm-sh` (309 KB, `brush-parser`): POSIX honey-shell supporting variables, `${u//pat/rep}`, `${u:off:len}`, `for`/`while`/`if`/arithmetic loops, shell functions (`$1..$9`, `$@`), pipes, `$(...)`, `<(...)`, in-memory VFS, `tr`/`rev`/`sed`/`awk`/`xargs`/`base64`/`xxd`/`cut`/`head`/`tail`, and honey-shimmed `curl`/`wget`/`nc`/`openssl`/`sh`/`eval`.
    - `minuki-wasm-js` (2.8 MB, `boa_engine` without ICU): ES2024 JS honey-VM with honey `fetch`, `XMLHttpRequest`, `http`/`https`, `fs` VFS-to-`child_process` taint linkage, `eval`, `Function` + locked `Function.prototype.constructor`, `setTimeout`/`setInterval`, `vm`, `dns`, `TextDecoder`/`TextEncoder`, `Buffer`, `atob`, and anti-fingerprinting cleanup.
  - Zero real host network, filesystem, environment, clock, or RNG access; per-invocation nonced taint tokens (`__MNK_T_<16hex>_<id>__`) immune to input spoofing; hard Wasm fuel, linear memory, host-heap, event-count, and per-document segment caps.
  - Reuses `libminuki`'s Stage 1 Display (`extract_rendered_segments`) and URL/allowlist classifier (`classify_url_with_config`), honoring `--allow-domain` / `extra_allowlist` and enriching unresolved Tier 1 Alarms with defanged target IOCs.
- **CLI & GitHub Action (`--sandbox`, `sandbox: "true"`):**
  - Wired into both `minuki check --sandbox` and `minuki github-check --sandbox` and exposed via Action input `sandbox` (default `"true"`).
- **Verification:**
  - `6/6` adversarial pitfall suites (host-heap flood, 30-block fan-out, infinite loops/memory/recursion traps, prototype-constructor bypass, anti-fingerprinting, taint spoofing, allowlist parity, 150 mutated fuzz inputs) and `22/22` `github_shield` end-to-end tests.
  - Swept `61,353` real public GitHub comments across two GH Archive slices (`2025-01-15-15` and `2025-02-15-15`): `0` new High/Critical false positives, `< 0.46%` POSIX trigger rate, `0.13%–0.40%` JS trigger rate, `max_comment_ms = 226 ms`.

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

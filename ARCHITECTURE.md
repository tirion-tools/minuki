# Architecture

One static behavior engine (`libminuki`) shared by a CLI and GitHub moderation shield (`minuki-cli` + GitHub Action), plus offline consumers such as email phishing pipelines and a planned desktop clipboard guard (`minuki-desktop`).

```text
           ┌──────────────────────────────────────────────────────────────────┐
           │                 libminuki (offline, stable Rust)                 │
           │                                                                  │
           │  1. Display   CommonMark (pulldown-cmark) + HTML5 (html5gum)     │
           │               + ASCII-scoped Unicode confusables / bidi          │
           │       │                                                          │
           │  2. Parse     tree-sitter-bash, tree-sitter-powershell,          │
           │               tree-sitter-javascript (opt-out feature `js`),     │
           │               and pure-Rust cmd.exe parser                       │
           │       │                                                          │
           │  3. Eval      Bounded AST static evaluator + pure-Rust flate2    │
           │               (variables, -f, -join, [char], Base64, GzipStream) │
           │       │                                                          │
           │  4. Describe  Unified BehaviorGraph of effects + DataLinks       │
           │               + explicit Uncertainty ("Couldn't tell")           │
           │       │                                                          │
           │  5. Decide    Reads ONLY BehaviorGraph + LureSignals             │
           │               → Verdict::{Clean, Uncertain, Suspicious, Alarm}   │
           └───────────────────────────────┬──────────────────────────────────┘
                                           │
                      ┌────────────────────┴────────────────────┐
                      ▼                                         ▼
     ┌────────────────────────────────────┐    ┌────────────────────────────────┐
     │     minuki-cli / GitHub Action     │    │  Offline Consumers (planned)   │
     │  - Local CLI (`minuki check`)      │    │  - Email phishing pipelines    │
     │  - GitHub REST actor-substance     │    │    (`--no-default-features`)   │
     │    reputation (flagged items only) │    │  - Desktop clipboard / shell   │
     │  - Verdict × ActorProfile policy   │    │    guard (`minuki-desktop`)    │
     │  - Defanged IOC & T&S job summary  │    └────────────────────────────────┘
     └────────────────────────────────────┘
```

---

## 1. Shared Core (`libminuki`)

`libminuki` compiles on stable Rust with `#![forbid(unsafe_code)]`, zero network calls, and zero process execution. Every stage is bounded in memory, time, and recursion depth (256 KiB document cap, 64 KiB parse cap, 150 ms parse timeout, 10,000 AST node cap, 20,000 eval step cap, 64 KiB decompression cap).

### Stage 1 — Display (`display.rs`, `unicode.rs`)
Renders raw comments into the exact command text a reader sees before any fast-exit check:
- **CommonMark & HTML5:** uses `pulldown-cmark` (fenced/indented code blocks, inline code, tables, strikethrough, blockquotes, lists) and `html5gum` (`<pre>`, split inline tags, HTML entities such as `&vert;` and `&#124;` with Base64 case preserved).
- **ASCII-scoped Unicode normalization (`unicode-security`, `unicode-normalization`):** detects bidirectional overrides, UTS #39 mixed-script homoglyphs (and single-letter Cyrillic/Greek Windows switches such as `/і`), fullwidth ASCII operators, Unicode modifier/compatibility CLI flags (`msiexec.exe -Q /paᶜKᵃGe`, `powershell -ᵉⁿᶜ`), and invisible characters only when wedged between visible ASCII characters — ordinary emoji ZWJ sequences, Persian/Arabic ZWNJ, math superscripts (`-xⁿ`), and CJK prose are never flagged as obfuscation.
- **Sound post-Display fast exit:** `is_plain_prose()` runs *after* Display rendering and never triggers on truncated inputs, eliminating prefilter/parser drift.

### Stage 2 — Parse (`parse/`)
Routes each rendered segment to one or more structural grammars:
- **`tree-sitter-bash`** (with a pre-parse guard ensuring non-Latin-1 code points never hit upstream C scanner `isdigit` UB)
- **`tree-sitter-powershell`**
- **`tree-sitter-javascript`** (behind default-on Cargo feature `js`; disable with `--no-default-features` for shell-only consumers)
- **Pure-Rust `cmd.exe` parser** (`^` caret escaping ignoring git `HEAD^1`, `set`, `%VAR:~a,b%` slicing)

### Stage 3 — Bounded Static Eval (`lower/`)
Walks each CST with hard step, depth, and byte budgets:
- **Bash:** pipelines, lists, subshells, `redirected_statement` (including `/dev/tcp` FD binding and `<&3`), here-strings, process substitution, quote/backslash/empty-var splits, `$IFS`, ANSI-C `$'...'` quotes, and single-level brace commands.
- **PowerShell:** backticks, `+` concat, `-f` format operator, `[char]`/`[char[]]` casts, `-join`, `[string]::Join`, `.Replace(...)`, negative reverse slices, `ForEach-Object` hex/XOR loops, `[Convert]::FromBase64String`, pure-Rust `flate2` `GzipStream`/`DeflateStream` decompression, `&(...)` / `&(gcm ...)` call operators, `[ScriptBlock]::Create`, and `Net.WebClient`.
- **JavaScript:** variable binding, `+`/template concat, `atob`, `Buffer.from(..., 'base64')`, `String.fromCharCode`, `fetch`+`eval`, and `child_process.execSync`.
- **Single wrapper peeler (`lower/mod.rs`):** peels `sudo`, `env`, `timeout`, `nohup`, `nice`, `doas`, `wsl`, `su -c`, `bash -lc`, `cmd /c`, `powershell -c`/`-enc`, `conhost --headless`, `start /min`, `find -exec`, `docker run`, `ssh`, `trap`, `eval`, and generic prefix wrappers in one place.

### Stage 4 — Effect & Dataflow IR (`ir.rs`)
Every grammar lowers into one shared `BehaviorGraph` of structured effects (`Fetch`, `Decode`, `Write`, `Run`, `ReadSecret`, `Send`, `Weaken`, `Hide`) linked by explicit `DataLink`s (pipes, command substitutions, variable bindings, and normalized file paths including `mv`/`cp`/`cat`/`tee`).

Unrelated commands in the same script (`curl https://api.example/x` followed by `bash build.sh`) produce separate effects with no `DataLink` between them and stay `Clean`.

### Stage 5 — Decision Engine (`decide.rs`, `lures.rs`)
Reads only `BehaviorGraph` and structured `LureSignals` (never raw text):
- **`Verdict::Alarm` (`Critical`):** linked untrusted fetch-to-run with obfuscation, hidden execution, security tampering, or ClickFix/FileFix framing; credential exfiltration (`ReadSecret` → `Send`); undecodable executed encoded blobs.
- **`Verdict::Suspicious` (`High`):** unobfuscated untrusted fetch-to-run; standalone Defender/Gatekeeper tampering or credential-store read; password-protected archive lures (untrusted archive/file-host download URL + explicit password cue in the same comment).
- **`Verdict::Uncertain` (`Medium`):** parse timeout, eval budget exceeded, input truncated, or undecodable blob without a higher finding.
- **`Verdict::Clean` (`Info`):** allowlisted HTTPS official installers (`sh.rustup.rs`, Homebrew, `uv`, Docker, etc.) plus caller-configured `extra_allowlist` / `allow-domains` entries (owned HTTPS domains or scoped repo paths like `raw.githubusercontent.com/owner/repo`, rejecting bare shared hosts, commit SHAs, PR refs, and comment attachments) with no obfuscation or evasion flags, and ordinary commands/prose.

---

## 2. GitHub Repo Shield (`minuki-cli`)

All GitHub API logic lives in `minuki-cli`, keeping `libminuki` strictly offline.

### Actor-Substance Reputation (`reputation.rs`)
Runs **only** when `libminuki` returns `Alarm`, `Suspicious`, or `Uncertain` AND the author is not `OWNER`/`MEMBER`/`COLLABORATOR`. Uses lightweight, `GITHUB_TOKEN`-safe REST endpoints (5 s timeout each, zero persistence):
- `GET /users/{login}` (account age, public repos, followers)
- `GET /users/{login}/events/public?per_page=30` (cross-repo comment bursts, foreign-thread cold replies, dormant-then-spike behavior)
- `GET /users/{login}/repos?sort=updated&per_page=10` (dummy/zero-star fork profile)
- `GET /search/issues?q=author:{login}+type:pr+is:merged&per_page=1` (external merged PR history)
- Zero-cost webhook signals (`author_association`, `< 90 s` reply latency)

Maps evidence to `Maintainer`, `Established`, `LowHistory`, `BotLike`, or `Unknown`, explaining every signal in the Job Summary. Any API or rate-limit error degrades safely to `Unknown` and never fails closed into blocking.

### Policy Table (`policy.rs`)
Combines `Verdict × ActorProfile` into deterministic content and block actions:
- `Clean` is always `NoAction`.
- `Maintainer` is never moderated or blocked.
- `Established` accounts report to maintainers without auto-deletion or auto-blocking.
- `Alarm` on `LowHistory`/`BotLike` minimizes or deletes comments, closes/locks spam threads, and optionally blocks (`--block-user`).
- `Suspicious` minimizes comments/reviews as `SPAM` for `LowHistory`/`BotLike` and is report-only on issues, PRs, and discussions (never auto-blocks). Password-protected archive lures are report-only for all profiles.
- `Uncertain` reports only for `LowHistory`/`Unknown` and minimizes for review only on `BotLike` (except safety-net `possible_missed_link`, which is always report-only).

---

## 3. Tier 2 Air-Gapped Wasm Honey-Sandbox (`minuki-sandbox`)

`minuki-sandbox` is an optional sibling crate wired into `minuki-cli` behind `--features sandbox` (never compiled into `libminuki`, so offline consumers such as Graphein remain zero-Wasm).

- **Host (`wasmi`, `#![forbid(unsafe_code)]`, zero JIT / zero RWX pages):** embeds two pure-Rust `wasm32-wasip1` guests compiled reproducibly from source via `build.rs` (`minuki-wasm-sh` 309 KB via `brush-parser`; `minuki-wasm-js` 2.8 MB via `boa_engine` without ICU).
- **Zero host capabilities:** no real network, filesystem, environment, clock, or RNG access; deterministic Wasm fuel, linear memory, host-heap, event-count, and per-document segment (`max_segments_per_doc = 4`) caps.
- **Unforgeable taint tracking:** per-invocation FNV-mixed nonced markers (`__MNK_T_<16hex>_<id>__`) returned by honey `fetch`/`curl`/`wget`/`nc`/`openssl` shims; closure-private taint tracking and locked `Function.prototype.constructor` in the JS guest.
- **Unified Display & allowlist parity:** operates on `libminuki::extract_rendered_segments` and classifies resolved URLs via `libminuki::classify_url_with_config` (honoring `--allow-domain`), while re-inspecting unfolded `honey_exec` commands through Tier 1.

---

## 4. Verification & Release Gates

- **Metamorphic variation suite (`tests/variations.rs`):** `8,200` checks across `display` (fences, HTML, emphasis, entities), `surround` (emoji/ZWJ, Persian ZWNJ, prose), `wrap` (`sudo`, `env`, `cmd /c`, `powershell -w hidden`, etc.), intra-command flag variations, and `pair` (harmless commands in the same script or adjacent block) — `0` failures.
- **Corpus, hardening, proptest & fuzz smoke:** 151-case red-team/benign corpus, 39 hardening suites, 6 review regression suites (`reboot_repro`–`reboot_repro_5`, `allow_domains`), `proptest` invariants, and 2,000+ mutated fuzz inputs.
- **Latency:** `< 1 ms` release p99 gate (`~480 µs` p99 across the full corpus).
- **Pre-release dataset gate (`scripts/release_validate.py`):** sweeps real public GitHub comments from GH Archive (`32,833` comments across two independent slices, `0` unexplained FPs), synthetic obfuscation + WAF + PowerShell `GzipStream` + JS `execSync` cases (`25/25`), and `.example`-sanitized MIT Atomic Red Team templates (`6/6`).

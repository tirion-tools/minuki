# Architecture

One static pure-Rust analysis core (`libminuki`) shared by a CLI and GitHub moderation shield (`minuki-cli` + GitHub Action), with a planned desktop guard (`minuki-desktop`) and email client integration.

```text
                     ┌────────────────────────────────────────────┐
                     │             libminuki (pure Rust)          │
                     │  - #![forbid(unsafe_code)], zero C/FFI     │
                     │  - CommonMark + HTML5 snippet extraction   │
                     │  - Unicode confusables / NFKC / bidi       │
                     │  - Fixed-point static deobfuscator (<= 8)  │
                     │  - Filename-tracked chain & intent rules   │
                     │  - Allowlist (URL + PSL) & plain summaries │
                     └───────────────┬──────────────┬─────────────┘
                                     │              │
               ┌─────────────────────┘              └──────────────────────┐
               ▼                                                           ▼
┌────────────────────────────────────┐                       ┌──────────────────────────────┐
│     minuki-cli / GitHub Action     │                       │   minuki-desktop (planned)   │
│  - Local CLI (`minuki check`)      │                       │  - Clipboard watcher         │
│  - Optional `minusone` AST pass    │                       │  - Win+R / shell paste guard │
│    (PowerShell + JS, Action build) │                       │  - Optional pre-exec hook    │
│  - GitHub Repo Shield moderation   │                       │  - 100% offline, < 1 ms      │
│  - Defanged IOC & T&S job summary  │                       └──────────────────────────────┘
└────────────────────────────────────┘
```

---

## 1. Shared Core (`libminuki`)

Pure-Rust library compiled with `#![forbid(unsafe_code)]`, zero C/FFI dependencies, zero network calls, and zero process execution. Memory and CPU are strictly bounded per input (264 KiB document cap, 64 KiB per-snippet cap, max 8 unfolding rounds, capped decoded Base64 size, and linear-time passes).

### 1.1 Standard Parsing & Normalization
Built on vetted pure-Rust crates rather than hand-rolled parsers:
- **Markdown & HTML extraction:** `pulldown-cmark` (fenced/indented code blocks, inline code, blockquotes, lists) and `html5gum` (`<pre>`, split inline tags, HTML entities such as `&vert;`). Also extracts plain-text command lines outside code blocks for two-step chain tracking.
- **Unicode spoofing (`unicode-security`, `unicode-normalization`):** detects and records bidirectional overrides (`U+202E`, `U+2066`–`U+2069`), zero-width/invisible characters (`U+200B`–`U+200D`, `U+FEFF`), UTS #39 mixed-script homoglyphs, and fullwidth ASCII shell operators while ignoring ordinary CJK/non-Latin prose and everyday symbols.
- **URL & domain normalization (`url`, `psl`):** normalizes schemes, `../` path traversals, userinfo spoofing, decimal/hex IPs, and registrable domains before allowlist evaluation.
- **Base64 (`base64`):** decodes canonical and non-canonical Base64 (UTF-8 and UTF-16LE) and flags unreadable or oversized executed Base64 literals.

### 1.2 Static Deobfuscation Passes (Fixed-Point, Max 8 Rounds)
Statically unfolds disguised commands without executing anything:
- **PowerShell:**
  - Backtick evasion (``i`r`m``, ``i`e`x``), `-f` format strings, string concatenation, `[char[]]` / `-join` / `[string]::Join`, `.Replace(...)`
  - `-EncodedCommand` / `-enc` / `-e` (UTF-16LE Base64) and `[Convert]::FromBase64String(...)`
  - Single-line variable assignment folding (`$a="..."; $b="..."; iex (irm $a$b)`)
- **POSIX Shell (`sh` / `bash` / `zsh`):**
  - `echo <b64> | base64 -d | sh`, `echo <hex> | xxd -r -p | sh`, ANSI-C hex quotes (`$'\x63...'`), `printf '\x...'`, `rev`
  - Quote/backslash splitting (`c''u\rl`), mid-word backslash-newline continuations (`cu\\\nrl`), `$IFS` / `${IFS}` separators, empty-variable/command-substitution splits (`c$@url`, `c${x}url`, `c$()url`, ``c``url``), and Bash brace expansion (`{curl,-s,...}|{bash,}`)
  - Simple variable concatenation (`u=http://...; curl -s $u | sh`)
- **Windows `cmd` / LOLBins:**
  - `^` caret escaping (`c^u^r^l`, `m^s^h^t^a`) and `%COMSPEC:~...%` environment variable slicing
  - `mshta`, `msiexec`, `certutil -urlcache`, `bitsadmin /transfer`, `regsvr32 /i:`, `rundll32`, `wscript`/`cscript`, `conhost --headless`, `finger.exe`, DNS-TXT cradles (`nslookup` / `Resolve-DnsName`), public WebDAV UNC paths, and FileFix Explorer lures

### 1.3 Dataflow Chains & Intent Rules
- **Filename-tracked chains (`chain.rs`):** tracks downloaded output files (`curl -o`, `wget -O`, `aria2c`, `axel`, `iwr -OutFile`, redirections) across lines and code blocks, unwrapping command wrappers (`env`, `sudo`, `timeout`, `nohup`, `nice`, etc.), and flags execution only when the downloaded file itself is run or passed to an interpreter.
- **Rule classes:**
  - **`R1` Obfuscated download-and-execute (Critical):** download primitive chained to execution (including process substitution, here-strings, globbed paths like `/???/c?rl`, PowerShell `[ScriptBlock]::Create`, wildcard `gcm`/`Get-Command`, `sal` alias remapping, or `osascript` / Gatekeeper quarantine stripping) combined with obfuscation or stealth evasion flags.
  - **`R2` Encoded shell execution (Critical / High):** decoded `powershell -enc` or `base64 -d | sh` payloads with malicious intent, or unreadable/oversized executed Base64 literals.
  - **`R3` Unobfuscated download-and-execute from untrusted host (High):** direct `curl | sh`, `irm | iex`, tracked two-step download-then-run, or remote socket/interpreter eval cradles (`/dev/tcp`, `openssl s_client | sh`, `nc`/`socat | sh`, PHP/Perl/Ruby inline eval-fetch) to a non-allowlisted host.
  - **`R4` ClickFix / FileFix lure framing (Context multiplier):** surrounding instructions telling the reader to press `Win+R`, `Win+X`, or `Ctrl+L` in File Explorer and paste a command.
  - **`R5` Credential / Defender / Gatekeeper tampering (High):** concrete credential paths paired with a read/upload command, or `Add-MpPreference` / `spctl --master-disable` tampering.

### 1.4 Allowlist & False-Positive Control
Official installers (`sh.rustup.rs`, Homebrew, `uv`, Docker, etc.) are allowlisted only when unobfuscated, over HTTPS, without path traversal or userinfo tricks, and without stealth evasion flags or secondary untrusted URLs. Every report returns `severity` (`Info | Low | Medium | High | Critical`), unfolded text, defanged hosts, and plain-language reasons.

---

## 2. CLI & GitHub Repo Shield (`minuki-cli`)

### 2.1 Optional AST Pass (`--features minusone`)
The standalone CLI release binary (`minuki-linux-x86_64`) is built on stable Rust with zero C/FFI dependencies. The ephemeral GitHub Action binary (`minuki-action-linux-x86_64`) optionally enables Airbus CERT's `minusone` AST deobfuscator (PowerShell + JavaScript, including `GzipStream`/`DeflateStream` decompression), bounded to 32 KiB per snippet, max 12 snippets, 1.5 s wall-clock budget, and `catch_unwind` isolation, with unfolded output re-scored by `libminuki`.

### 2.2 GitHub Moderation Behavior
`minuki github-check` inspects `issues`, `issue_comment`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `discussion`, and `discussion_comment` webhook JSON payloads without checking out repository or PR code.
- **Behavioral escalation:** combines static verdicts with GitHub `author_association` and reply latency (`High` from a non-maintainer posted `< 90 s` after the parent opened escalates to `Critical`).
- **Safe defaults:** minimizes `Critical` and `High` comments/reviews as `SPAM`, closes and locks spam issues/PRs/discussions, and writes defanged indicators plus a ready-to-file Trust & Safety summary to the job summary. Comment deletion (`critical-action: delete`) and user/org blocking (`block-user: "true"` with `MINUKI_BLOCK_TOKEN`) are opt-in.
- **Maintainer bypass:** `OWNER`, `MEMBER`, and `COLLABORATOR` authors are never moderated or blocked.

---

## 3. Planned Surfaces

- **Desktop Clipboard & Terminal Guard (`minuki-desktop`):** event-driven Windows (`WM_CLIPBOARDUPDATE`) and Linux (Wayland/X11) clipboard guard plus optional PowerShell (`PSReadLine`) and Bash/Zsh pre-exec hooks, running `libminuki` 100% offline with zero clipboard persistence.
- **Sub-Second GitHub App:** lightweight webhook server reacting in `< 1 s` across repositories.
- **Email Integration:** linking `libminuki` into desktop email phishing pipelines to flag ClickFix copy-paste lures in incoming mail.

---

## 4. Testing, Fuzzing & Release Validation

- **Corpus & hardening tests:** 151-case red-team and benign corpus (enforcing strict `Info` on benign commands, 0 `High`/`Critical` FPs), WAF bypass suite, and `proptest` invariants.
- **Performance:** Criterion benchmarks and a `< 1 ms` release latency test (`~84 µs` p99 across the full corpus).
- **Fuzzing:** nightly `cargo-fuzz` runs up to 256 KiB inputs guaranteeing zero panics or hangs.
- **Pre-release dataset gate (`scripts/release_validate.py`):** sweeps 21,362 real public GitHub comments from GH Archive (`0` false positives), a synthetic obfuscation + WAF matrix, and `.example`-sanitized MIT Atomic Red Team templates (`T1059.001`, `T1059.004`, `T1105`).
- **Safety invariant:** all committed fixtures use RFC 2606 `.example` domains and zero live malware.

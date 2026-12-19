# Architecture

One static Rust analysis core (`libminuki`) shared by a GitHub moderation shield (`minuki-github`), a lightweight desktop guard (`minuki-desktop`), and optionally Graphein's own email lure scorer.

```text
                     ┌──────────────────────────────────────┐
                     │            libminuki (Rust)          │
                     │  - Unicode & invisible-char stripper │
                     │  - PowerShell / POSIX / cmd lexer    │
                     │  - Static string/Base64/format fold  │
                     │  - Download-and-exec pipeline rules  │
                     │  - Plain-language explanation builder│
                     └──────────┬───────────────┬───────────┘
                                │               │
          ┌─────────────────────┘               └──────────────────────┐
          ▼                                                            ▼
┌──────────────────────────────┐                          ┌──────────────────────────────┐
│        minuki-github         │                          │        minuki-desktop        │
│  1. GitHub Action (drop-in)  │                          │  1. Clipboard watcher        │
│  2. GitHub App (< 1s webhook)│                          │  2. Win+R / Shell paste guard│
│  - Account/velocity signals  │                          │  3. Optional pre-exec hook   │
│  - Auto-hide / delete / block│                          │  - 100% offline, < 2 ms      │
│  - Maintainer IOC alert      │                          │  - Plain-language intercept  │
└──────────────────────────────┘                          └──────────────────────────────┘
```

---

## 1. Shared Core (`libminuki`)

Pure Rust library, zero network calls, zero process execution, bounded memory and CPU per input (hard caps on input length, recursion/unfolding passes, and decoded Base64 size; fuzz-tested with `cargo-fuzz`).

### 1.1 Normalization & Invisible-Character Stripping
Before lexing, detect and record (as explicit signals, not silently discarded):
- Bidirectional overrides (`U+202E` RLO, `U+2066`–`U+2069`)
- Zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`)
- Cyrillic/Greek homoglyphs inside domains or command keywords
- PowerShell backtick evasion (``i`e`x``, ``i`r`m``, ``I`nvoke-`Expression``)
- Bash empty-quote / backslash evasion (`c""url`, `c\url`, `b''ash`)

### 1.2 Static Deobfuscation Passes (Fixed-Point, Max 8 Rounds)
Statically fold expressions into plain strings without executing anything:
- **PowerShell:**
  - `-f` format operator: `"s{0}log.{1}" -f "ys","example"` → `"syslog.example"`
  - String concatenation (`"ht"+"tp"+"s://..."`), `[char]` arrays (`[char]105+[char]101+[char]120`), `-join`, `.Replace(...)`
  - `-EncodedCommand` / `-enc` / `-e` (UTF-16LE Base64 decode)
  - `[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(...))`
  - Variable assignment propagation for single-line chains (`$a="..."; $b="..."; iex (irm $a$b)`)
- **POSIX Shell (`sh` / `bash` / `zsh`):**
  - `echo <b64> | base64 -d | sh` / `bash`
  - ANSI-C quoting (`$'\x63\x75\x72\x6c'`), `printf '\x...'`, `rev` reversals
  - Simple variable concatenation (`u=http://...; curl -s $u | sh`)
- **Windows `cmd` / LOLBins:**
  - `^` caret escaping (`p^o^w^e^r^s^h^e^l^l`, `m^s^h^t^a`)
  - Environment variable slicing (`%COMSPEC:~...%`)
  - `mshta`, `certutil -urlcache -f`, `bitsadmin /transfer`, `regsvr32 /s /n /u /i:http...`, `rundll32`, `wscript`/`cscript`, `curl.exe ... | cmd`

### 1.3 Pipeline & Intent Rules
Classify parsed commands into structured findings:
- **`R1` Obfuscated download-and-execute (Critical):** any download primitive (`irm`, `iwr`, `Invoke-WebRequest`, `Net.WebClient.DownloadString`, `curl`, `wget`, `mshta`, `certutil`, `bitsadmin`) chained into execution (`iex`, `Invoke-Expression`, `sh`, `bash`, `python`, `cmd /c`, `Start-Process`) **plus** obfuscation (format string, Base64, backticks, caret/quote splitting, hidden Unicode).
- **`R2` Encoded shell execution (Critical):** `powershell -enc/-EncodedCommand` whose decoded payload downloads remote content, disables Defender/AMSI, accesses browser credential stores, or spawns hidden windows (`-WindowStyle Hidden`, `-ep Bypass`).
- **`R3` Unobfuscated download-and-execute from untrusted host (High):** `curl -fsSL <url> | sh` or `irm <url> | iex` pointing to a raw IP, URL shortener, paste site, or non-allowlisted domain.
- **`R4` ClickFix / Run-box lure framing (Context multiplier):** surrounding text (in GitHub comments or emails) instructing the user to press `Win+R`, `Win+X`, open PowerShell/Terminal, paste, and hit Enter.
- **`R5` Credential / wallet / Defender-tampering primitives (High):** commands touching `Add-MpPreference -ExclusionPath`, `Local State` / `Login Data`, SSH/GPG keys, or exfiltrating via `Invoke-RestMethod -Method Post` / Telegram / Discord webhooks.

### 1.4 Allowlist & Low False-Positive Design
Legitimate developer install commands exist (`https://sh.rustup.rs`, `https://raw.githubusercontent.com/Homebrew/install/...`, `https://get.docker.com`).
- Rules separate **obfuscated** (almost never legitimate — always Critical) from **unobfuscated** (checked against a curated, auditable allowlist of official installer URLs; allowlisted URLs are never flagged as High unless obfuscated or paired with suspicious extra flags).
- Every finding includes:
  - `severity`: `Info | Low | Medium | High | Critical`
  - `deobfuscated`: the unfolded command text
  - `extracted_urls`: normalized hosts/URLs found after unfolding
  - `reasons`: machine-readable rule IDs + plain-language explanation

---

## 2. Surface 1 — GitHub Repo Shield (`minuki-github`)

Protects open-source repositories from automated issue/PR/discussion malware replies.

### 2.1 Behavioral & Account Signals (Combined with `libminuki`)
A comment score combines static command analysis with GitHub metadata:
- Author association (`NONE` / first-time commenter vs. `OWNER` / `MEMBER` / `COLLABORATOR` / `CONTRIBUTOR`).
- Reply latency (seconds between parent issue creation and comment timestamp; bots frequently reply in `< 90 s`).
- Account metadata (account age, public repos, prior commits/issues in the org).
- Presence of fenced code blocks or inline shell commands combined with imperative framing ("Open PowerShell", "Win+X", "paste this").

### 2.2 Enforcement Policy
- **Critical (e.g., `R1` obfuscated download-and-exec, or `R2` malicious `-enc` from non-maintainer):**
  1. Immediately delete the comment (or minimize as `SPAM` via GraphQL `minimizeComment`, configurable; deleting prevents email-archived web readers from clicking while keeping the full raw text in the maintainer audit log).
  2. Block the user from the org/repo (`PUT /orgs/{org}/blocks/{username}`).
  3. Notify maintainers (GitHub Security/Issue log, webhook, or email) with the deobfuscated command, extracted domain, and a ready-to-file GitHub Trust & Safety report summary.
- **High (e.g., `R3` unobfuscated `curl|sh` to unknown domain from `NONE` author):**
  1. Minimize comment as `SPAM` immediately so casual readers don't run it.
  2. Ping maintainers for one-click confirm/unhide.
- **Maintainer bypass:** `OWNER` / `MEMBER` / `COLLABORATOR` comments are never auto-deleted (optional warn-only mode for compromised-maintainer detection).

### 2.3 Deployment Options
1. **GitHub Action (Phase 1 — immediate):** single `.github/workflows/minuki.yml` listening on `issue_comment`, `issues`, `pull_request_review_comment`, `discussion`, `discussion_comment`. Zero hosting cost; fires in ~5–15 seconds.
2. **GitHub App / Webhook Server (Phase 3 — sub-second):** tiny Rust HTTP service verifying `X-Hub-Signature-256` and executing moderation API calls in `< 1 s` (beating the victim's email notification click). Supports org-wide installation and an opt-in shared IOC domain feed.

---

## 3. Surface 2 — Desktop Clipboard & Terminal Guard (`minuki-desktop`)

Protects everyday Windows and Linux users (including family & friends) from ClickFix fake-CAPTCHA pages, malicious GitHub replies, and poisoned tutorial commands.

### 3.1 Clipboard Watcher (Windows & Linux)
- **Windows:** lightweight tray/background utility using `AddClipboardFormatListener` (`WM_CLIPBOARDUPDATE`) — event-driven, zero polling, `< 5 MB` RAM, signed binary.
- **Linux:** Wayland (`wl-paste --watch` / `zwlr_data_control_manager_v1`) and X11 (`XFixesSelectSelectionInput`) listener.
- On every plain-text clipboard copy (`<= 64 KB`):
  1. Runs `libminuki::inspect(text)` locally in `< 1 ms`.
  2. If benign (99.99% of copies): does nothing, stores nothing, logs nothing (clipboard privacy preserved — zero persistence of user clipboard content).
  3. If `High` or `Critical`:
     - Optionally **quarantines/clears the clipboard** immediately (configurable; default on for `Critical` obfuscated payloads) so a reflexive `Ctrl+V + Enter` in `Win+R` or PowerShell executes nothing.
     - Displays a calm, high-contrast native alert showing:
       - What was stopped ("This copied command downloads and runs code from `syslog[.]example`.")
       - The **deobfuscated** command behind a "Show what it really says" toggle
       - Plain actions: **Keep cleared (Recommended)** / **Restore to clipboard once**

### 3.2 Shell Pre-Exec Hook (Optional Layer)
For developers and power users:
- **PowerShell:** small `PSReadLine` `AddToHistoryHandler` / key-handler check calling `minuki check --stdin`.
- **Bash / Zsh:** lightweight `preexec` / bracketed-paste hook calling `minuki check --stdin`.
- Blocks execution before the shell interprets the command when `Critical` is detected, printing the unfolded URL and requiring explicit confirmation.

### 3.3 Graphein Integration
- `libminuki` can be linked into Graphein's `mail-signals` crate (just like `libmaillookalike`) to add a ClickFix / copy-paste-command phishing signal when an email tells the reader to open PowerShell / Terminal / `Win+R` and paste a command.

---

## 4. Testing, Fuzzing & Red-Team Corpus

- **Unit & deobfuscation tests:** every obfuscation family (PowerShell `-f`, backticks, Base64/UTF-16LE, char joins, Bash `base64 -d | sh`, ANSI-C quotes, `mshta`/`certutil`, bidi/zero-width tricks) with exact expected unfolded strings and extracted domains.
- **False-positive corpus:** real-world benign GitHub comments, PowerShell admin snippets, `rustup`, `brew`, `winget`, `apt`, Docker, and CI YAML snippets — must score `0` false positives on `Critical`/`High`.
- **Fuzzing:** `cargo-fuzz` targets over the lexer, static folder, and rule engine guaranteeing bounded time/memory and zero panics on arbitrary bytes.
- **Privacy rule:** all committed corpus samples use RFC 2606 `.example` / defanged domains and zero live malware payloads.

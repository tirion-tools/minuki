# Threat Watch & Triage Checklist

Copy-paste social-engineering lures (ClickFix, FileFix, CrashFix) and living-off-the-land download cradles evolve faster than traditional CVEs. This checklist defines what Minuki monitors, how new techniques are triaged against `libminuki`'s invariants, and how confirmed gaps become permanent tests in `corpus/redteam.json`.

## 1. Cadence

- **Daily automated scan (`.github/workflows/threat-watch.yml`):** Quiet unless actionable. Polls upstream detection-rule, LOLBin, and threat-intelligence repositories for new ClickFix/FileFix/LOLBin commits over the last 48 hours (deduplicated by commit SHA). Opens or updates a single `threat-watch` issue only when new matching commits land.
- **Weekly deep dive:** Review any open `threat-watch` digest, test newly documented techniques directly against `minuki check`, and update the public code-verified log at `https://tirion.tools/minuki/advisories`.

## 2. Watched Sources

| Source | Focus |
|---|---|
| `SigmaHQ/sigma` (`rules/windows/process_creation`, `rules/windows/powershell`, `rules/macos`, `rules/linux`) | New ClickFix, FileFix, CrashFix, PowerShell cradle, and shell execution rules |
| `LOLBAS-Project/LOLBAS` (`yml/OSBinaries`, `yml/OSScripts`) | Newly documented Windows living-off-the-land download/execution binaries |
| `infosecB/LOOBins` (`LOOBins/`) | macOS living-off-the-land binaries and Gatekeeper bypass primitives |
| `GTFOBins/GTFOBins.github.io` (`_gtfobins/`) | Linux living-off-the-land download and execution primitives |
| `coreruleset/coreruleset` (`tests/regression/tests/REQUEST-932-APPLICATION-ATTACK-RCE`) | OWASP CRS Unix/Windows command-injection and shell WAF bypass regression tests |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | Active ClickFix, KongTuke, Lumma, StealC, and AMOS campaign notes |
| `Threatray/threat-research` | Emerging infostealer loaders and YARA signatures |
| RustSec / Dependabot | Dependency advisories for `libminuki` and `minuki-cli` (`libminuki` has zero network or C/FFI dependencies) |

## 3. Triage & Hardening Protocol

1. **Test against `minuki check` directly** (never assume coverage from memory).
2. **Fix the general invariant, not one campaign string:** Add the missing deobfuscation pass, LOLBin primitive, evasion flag, or lure pattern in `libminuki` rather than hardcoding rotating attacker domains.
3. **Add both red-team and benign fixtures:** Every new technique gets a synthetic RFC 2606 `.example` test case in `corpus/redteam.json` plus a benign negative control in `corpus/benign.json` (zero false positives on legitimate developer workflows).
4. **Verify latency & fuzz bounds:** `cargo test --workspace` (`RUSTFLAGS="-D warnings"`) and `cargo test --release -p libminuki --test bench_latency` (`< 1 ms` p99 gate).
5. **Release & publish proof:** Tag a release and add the entry to `https://tirion.tools/minuki/advisories` linking directly to the public test case.

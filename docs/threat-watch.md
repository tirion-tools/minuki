# Upstream Threat Watch

Copy-paste social-engineering lures (ClickFix, FileFix, CrashFix), living-off-the-land download cradles, and shell WAF bypasses evolve quickly. Minuki runs a daily automated workflow ([`.github/workflows/threat-watch.yml`](../.github/workflows/threat-watch.yml)) that polls upstream detection-rule, LOLBin, and threat-intelligence repositories for new commits over the last 48 hours and opens a deduplicated digest issue when relevant updates land.

## Watched Sources

| Source | Focus |
|---|---|
| `SigmaHQ/sigma` (`rules/windows/process_creation`, `rules/windows/powershell`, `rules/macos`, `rules/linux`) | ClickFix, FileFix, CrashFix, PowerShell cradle, and shell execution rules |
| `LOLBAS-Project/LOLBAS` (`yml/OSBinaries`, `yml/OSScripts`) | Windows living-off-the-land download and execution binaries |
| `infosecB/LOOBins` (`LOOBins/`) | macOS living-off-the-land binaries and Gatekeeper bypass primitives |
| `GTFOBins/GTFOBins.github.io` (`_gtfobins/`) | Linux living-off-the-land download and execution primitives |
| `coreruleset/coreruleset` (`tests/regression/tests/REQUEST-932-APPLICATION-ATTACK-RCE`) | OWASP CRS Unix/Windows command-injection and shell WAF bypass regression tests |
| `PaloAltoNetworks/Unit42-timely-threat-intel` | ClickFix and copy-paste loader campaign notes |
| `Threatray/threat-research` | Emerging loader and infostealer research |
| RustSec / Dependabot | Dependency advisories for `libminuki` and `minuki-cli` |

Public detection coverage and release hardening entries are published at [tirion.tools/minuki/advisories](https://tirion.tools/minuki/advisories).

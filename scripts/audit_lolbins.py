#!/usr/bin/env python3
"""Offline/API coverage audit comparing libminuki against LOLBAS, LOOBins, and GTFOBins.

Lists well-known download/execute binaries from upstream living-off-the-land catalogs
and reports which ones already appear in libminuki's detection rules vs. uncovered candidates.
Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_FILES = [
    ROOT / "crates/libminuki/src/rules.rs",
    ROOT / "crates/libminuki/src/chain.rs",
    ROOT / "crates/libminuki/src/credentials.rs",
]
API_BASE = "https://api.github.com"

CATALOGS = [
    ("LOLBAS (Windows OSBinaries)", "LOLBAS-Project/LOLBAS", "yml/OSBinaries"),
    ("LOOBins (macOS)", "infosecB/LOOBins", "LOOBins"),
    ("GTFOBins (Linux)", "GTFOBins/GTFOBins.github.io", "_gtfobins"),
]


def list_catalog_binaries(repo: str, path: str, token: str | None) -> list[str]:
    url = f"{API_BASE}/repos/{repo}/contents/{path}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "minuki-lolbin-audit/0.5"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        items = json.loads(resp.read().decode("utf-8"))
    names = []
    for item in items:
        if item.get("type") != "file":
            continue
        stem = pathlib.Path(item["name"]).stem.lower()
        if stem and not stem.startswith("."):
            names.append(stem)
    return sorted(set(names))


def main() -> int:
    source_blob = "\n".join(p.read_text(encoding="utf-8") for p in SRC_FILES).lower()
    token = os.environ.get("GITHUB_TOKEN") or None

    for label, repo, path in CATALOGS:
        try:
            bins = list_catalog_binaries(repo, path, token)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as exc:
            print(f"[{label}] fetch failed: {exc}", file=sys.stderr)
            continue

        covered = [b for b in bins if re.search(rf'"{re.escape(b)}(?:\.exe)?"', source_blob)]
        uncovered = [b for b in bins if b not in covered]
        print(f"\n=== {label}: {len(covered)}/{len(bins)} referenced in libminuki ===")
        print("Covered:", ", ".join(covered[:30]) + (" ..." if len(covered) > 30 else ""))
        print(f"Uncovered sample ({len(uncovered)} total):", ", ".join(uncovered[:20]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

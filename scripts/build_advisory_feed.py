#!/usr/bin/env python3
"""
Build `minuki-advisories-v1.json` by combining:
  1. Curated plain-English router/Dropbear/IoT advisories (`advisories/curated.json`)
  2. Fast-lane authoritative first-party shipping version floors & active zero-day feeds:
     - Apple Software Lookup (`https://gdmf.apple.com/v2/pmv`) for iOS / iPadOS / macOS
     - Google Chrome VersionHistory API for stable Chrome
     - Mozilla Product Details JSON for stable Firefox
     - CISA Known Exploited Vulnerabilities (KEV) filtered to consumer routers/IoT/browsers/OS

Pure Python 3 stdlib (zero pip dependencies). Fails gracefully on any individual upstream
timeout so one flaky vendor API never breaks the rest of the feed.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

USER_AGENT = "minuki-advisory-builder/0.5 (+https://github.com/tirion-tools/minuki)"
HTTP_TIMEOUT_SECS = 20

# Consumer-only vendor/product watchlist for CISA KEV triage (no enterprise SAP/Oracle noise).
CONSUMER_KEV_VENDORS = {
    "apple",
    "google",
    "mozilla",
    "microsoft",
    "asus",
    "asustek",
    "tp-link",
    "netgear",
    "d-link",
    "linksys",
    "synology",
    "qnap",
    "hikvision",
    "reolink",
    "dahua",
    "ubiquiti",
    "mikrotik",
    "zyxel",
    "belkin",
    "dropbear",
    "openssh",
    "openwrt",
    "7-zip",
    "videolan",
    "zoom",
}


def fetch_json(url: str) -> Any | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
            raw = resp.read(16 * 1024 * 1024)
        return json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        print(f"[warn] upstream fetch failed for {url}: {exc}", file=sys.stderr)
        return None


def version_tuple(v: str) -> tuple[int, ...]:
    nums: list[int] = []
    for part in v.strip().split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    return tuple(nums)


def collect_apple_advisories() -> list[dict[str, Any]]:
    """Query Apple's official public `gdmf.apple.com/v2/pmv` catalog for latest iOS/macOS."""
    data = fetch_json("https://gdmf.apple.com/v2/pmv")
    if not isinstance(data, dict):
        return []
    public_sets = data.get("PublicAssetSets") or data.get("AssetSets") or {}
    out: list[dict[str, Any]] = []

    for key, os_family, label, steps in [
        (
            "iOS",
            "ios",
            "iPhone / iPad (iOS)",
            [
                "On your iPhone or iPad, open Settings -> General -> Software Update.",
                "Tap Update Now to install the latest Apple security release.",
            ],
        ),
        (
            "macOS",
            "macos",
            "Mac (macOS)",
            [
                "On your Mac, open System Settings -> General -> Software Update.",
                "Install the latest Apple security update and restart.",
            ],
        ),
    ]:
        entries = public_sets.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        versions = [
            str(e.get("ProductVersion", "")).strip()
            for e in entries
            if isinstance(e, dict) and e.get("ProductVersion")
        ]
        versions = [v for v in versions if v and v[0].isdigit()]
        if not versions:
            continue
        latest = max(versions, key=version_tuple)
        # Keep the major.minor floor cleanly (e.g., if latest is 18.4.1, nudge devices < 18.4.1)
        out.append(
            {
                "id": f"MNK-FAST-APPLE-{os_family.upper()}",
                "cve": None,
                "urgency": "recommended",
                "actively_exploited": False,
                "matcher": {
                    "kind": "os_version",
                    "os_family": os_family,
                    "affected_below": latest,
                },
                "title": f"Update your {label} to version {latest}",
                "plain_summary": f"Apple has released {label} {latest} with security fixes. Keeping phones and Macs up to date stops the majority of browser and messaging zero-days.",
                "steps": steps,
                "unpatchable_workaround": "If your device is too old for the latest major version, install all available security updates and avoid untrusted links.",
                "source_url": "https://support.apple.com/en-us/100100",
            }
        )
    return out


def collect_chrome_advisory() -> list[dict[str, Any]]:
    data = fetch_json(
        "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions?pageSize=1"
    )
    if not isinstance(data, dict):
        return []
    versions = data.get("versions")
    if not isinstance(versions, list) or not versions:
        return []
    latest = str(versions[0].get("version", "")).strip()
    if not latest:
        return []
    return [
        {
            "id": "MNK-FAST-CHROME",
            "cve": None,
            "urgency": "recommended",
            "actively_exploited": False,
            "matcher": {
                "kind": "app_version",
                "app": "chrome",
                "affected_below": latest,
            },
            "title": f"Update Google Chrome to version {latest}",
            "plain_summary": "A newer Chrome security release is available. Web browsers are the #1 target for zero-day attacks.",
            "steps": [
                "Open Chrome, click the three-dot menu -> Help -> About Google Chrome.",
                "Let the update finish and click Relaunch.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://chromereleases.googleblog.com/",
        }
    ]


def collect_firefox_advisory() -> list[dict[str, Any]]:
    data = fetch_json("https://product-details.mozilla.org/1.0/firefox_versions.json")
    if not isinstance(data, dict):
        return []
    latest = str(data.get("LATEST_FIREFOX_VERSION", "")).strip()
    if not latest:
        return []
    return [
        {
            "id": "MNK-FAST-FIREFOX",
            "cve": None,
            "urgency": "recommended",
            "actively_exploited": False,
            "matcher": {
                "kind": "app_version",
                "app": "firefox",
                "affected_below": latest,
            },
            "title": f"Update Mozilla Firefox to version {latest}",
            "plain_summary": "A newer Firefox security release is available.",
            "steps": [
                "Open Firefox -> Menu -> Help -> About Firefox (or update via your system package manager).",
                "Restart Firefox to finish installing security fixes.",
            ],
            "unpatchable_workaround": None,
            "source_url": "https://www.mozilla.org/en-US/security/advisories/",
        }
    ]


def collect_cisa_kev_consumer_triage(existing_cves: set[str]) -> list[dict[str, Any]]:
    """Return newly seen consumer-watchlist CISA KEV entries for curated plain-English review."""
    data = fetch_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    if not isinstance(data, dict):
        return []
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []

    recent_consumer: list[dict[str, Any]] = []
    # Check the most recent 60 KEV additions for consumer hardware/software.
    for v in vulns[-60:]:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID", "")).strip()
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        hay = f"{vendor} {product}".lower()
        if cve in existing_cves:
            continue
        if any(tok in hay for tok in CONSUMER_KEV_VENDORS):
            recent_consumer.append(
                {
                    "cve": cve,
                    "vendor": vendor,
                    "product": product,
                    "date_added": v.get("dateAdded", ""),
                    "short_description": v.get("shortDescription", ""),
                    "required_action": v.get("requiredAction", ""),
                }
            )
    return recent_consumer


def main() -> int:
    parser = argparse.ArgumentParser(description="Build signed Minuki consumer advisory feed")
    parser.add_argument(
        "--curated",
        type=Path,
        default=Path("advisories/curated.json"),
        help="Path to curated plain-English advisories JSON",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dist/minuki-advisories-v1.json"),
        help="Output path for minuki-advisories-v1.json",
    )
    parser.add_argument(
        "--triage-report",
        type=Path,
        default=None,
        help="Optional output path for new consumer CISA KEV triage summary JSON",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip upstream network fetches (build from curated.json only)",
    )
    args = parser.parse_args()

    curated_doc = json.loads(args.curated.read_text(encoding="utf-8"))
    advisories: list[dict[str, Any]] = list(curated_doc.get("curated_advisories", []))
    existing_cves = {str(a["cve"]) for a in advisories if a.get("cve")}
    triage_items: list[dict[str, Any]] = []

    if not args.offline:
        advisories.extend(collect_apple_advisories())
        advisories.extend(collect_chrome_advisory())
        advisories.extend(collect_firefox_advisory())
        triage_items = collect_cisa_kev_consumer_triage(existing_cves)

    feed = {
        "schema_version": 1,
        "created_unix": int(time.time()),
        "advisories": advisories,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(feed, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(advisories)} advisories to {args.output}")

    if args.triage_report is not None:
        args.triage_report.parent.mkdir(parents=True, exist_ok=True)
        args.triage_report.write_text(
            json.dumps(triage_items, indent=2) + "\n", encoding="utf-8"
        )
        print(f"Wrote {len(triage_items)} CISA KEV triage items to {args.triage_report}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

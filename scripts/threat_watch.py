#!/usr/bin/env python3
"""Minuki automated threat-watch scanner.

Polls upstream Sigma, LOLBAS, LOOBins, GTFOBins, OWASP CRS (932 RCE), and CTI
GitHub repositories for recent commits related to ClickFix, FileFix, CrashFix,
LOLBins, WAF shell bypasses, and copy-paste download-and-execute cradles.

Zero third-party dependencies (Python 3 stdlib only). Quiet unless actionable.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

USER_AGENT = "minuki-threat-watch/0.5"
API_BASE = "https://api.github.com"

KEYWORDS_RE = re.compile(
    r"(clickfix|filefix|crashfix|nexshield|kongtuke|pastejack|clipboard|"
    r"infostealer|lumma|stealc|amos|atomic\s*stealer|vidar|redline|"
    r"powershell|iex|irm|invoke-restmethod|invoke-webrequest|invoke-expression|"
    r"encodedcommand|scriptblock|mshta|certutil|bitsadmin|regsvr32|msiexec|"
    r"finger\.exe|conhost|nslookup|resolve-dnsname|osascript|quarantine|"
    r"webdav|download\s*cradle|lolbin|loobin|curl.*sh|wget.*sh)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class WatchSource:
    label: str
    repo: str
    path: str | None
    filter_keywords: bool


SOURCES: list[WatchSource] = [
    WatchSource("Sigma (Win Process)", "SigmaHQ/sigma", "rules/windows/process_creation", True),
    WatchSource("Sigma (PowerShell)", "SigmaHQ/sigma", "rules/windows/powershell", True),
    WatchSource("Sigma (macOS)", "SigmaHQ/sigma", "rules/macos", True),
    WatchSource("Sigma (Linux)", "SigmaHQ/sigma", "rules/linux", True),
    WatchSource("LOLBAS (OSBinaries)", "LOLBAS-Project/LOLBAS", "yml/OSBinaries", False),
    WatchSource("LOLBAS (OSScripts)", "LOLBAS-Project/LOLBAS", "yml/OSScripts", False),
    WatchSource("LOOBins (macOS)", "infosecB/LOOBins", "LOOBins", False),
    WatchSource("GTFOBins (Linux)", "GTFOBins/GTFOBins.github.io", "_gtfobins", False),
    WatchSource(
        "OWASP CRS (RCE 932)",
        "coreruleset/coreruleset",
        "tests/regression/tests/REQUEST-932-APPLICATION-ATTACK-RCE",
        False,
    ),
    WatchSource("Unit 42 Threat Intel", "PaloAltoNetworks/Unit42-timely-threat-intel", None, True),
    WatchSource("Threatray Research", "Threatray/threat-research", None, True),
]


@dataclass
class Hit:
    source: str
    repo: str
    sha: str
    date: str
    title: str
    url: str


def gh_request(
    method: str,
    url: str,
    token: str | None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, body
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return 0, str(exc)


def fetch_source_hits(source: WatchSource, since_iso: str, token: str | None) -> tuple[list[Hit], str | None]:
    params = {"since": since_iso, "per_page": "30"}
    if source.path:
        params["path"] = source.path
    url = f"{API_BASE}/repos/{source.repo}/commits?{urllib.parse.urlencode(params)}"
    status, data = gh_request("GET", url, token)
    if status != 200 or not isinstance(data, list):
        return [], f"{source.label} ({source.repo}): HTTP {status}"

    hits: list[Hit] = []
    for item in data:
        sha = str(item.get("sha", ""))[:10]
        commit = item.get("commit", {}) or {}
        message = str(commit.get("message", "")).strip()
        title = message.splitlines()[0].strip() if message else "(no message)"
        date = str((commit.get("committer") or {}).get("date") or (commit.get("author") or {}).get("date") or "")[:10]
        html_url = str(item.get("html_url", ""))

        if source.filter_keywords and not KEYWORDS_RE.search(message):
            continue

        hits.append(
            Hit(
                source=source.label,
                repo=source.repo,
                sha=sha,
                date=date,
                title=title,
                url=html_url,
            )
        )
    return hits, None


def format_digest(hits: list[Hit], lookback_days: int, warnings: list[str]) -> str:
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    lines = [
        f"## Minuki Threat Watch — {today}",
        "",
        f"Found **{len(hits)}** new upstream commit(s) in the last {lookback_days} day(s) matching ClickFix / FileFix / LOLBin watch sources.",
        "",
        "| Date | Source | Commit | Summary |",
        "| --- | --- | --- | --- |",
    ]
    for h in hits:
        safe_title = h.title.replace("|", "\\|").replace("`", "'")
        lines.append(f"| {h.date} | {h.source} | [`{h.sha}`]({h.url}) | {safe_title} |")

    lines.extend(
        [
            "",
            "### Triage Checklist",
            "- Test any new command cradle or obfuscation trick directly with `minuki check`.",
            "- If a gap is found, add synthetic RFC 2606 `.example` cases to `corpus/redteam.json` and benign controls to `corpus/benign.json`.",
            "- Update `https://tirion.tools/minuki/advisories` when a new class is covered or patched.",
        ]
    )

    if warnings:
        lines.append("")
        lines.append("### Source Warnings")
        for w in warnings:
            lines.append(f"- {w}")

    return "\n".join(lines) + "\n"


def ensure_label(target_repo: str, label: str, token: str) -> None:
    url = f"{API_BASE}/repos/{target_repo}/labels"
    gh_request(
        "POST",
        url,
        token,
        {
            "name": label,
            "color": "d4a857",
            "description": "Automated upstream ClickFix / LOLBin threat-watch digest",
        },
    )


def find_existing_watch_issue(target_repo: str, label: str, token: str) -> tuple[int | None, str]:
    params = urllib.parse.urlencode({"state": "open", "labels": label, "per_page": "5"})
    url = f"{API_BASE}/repos/{target_repo}/issues?{params}"
    status, data = gh_request("GET", url, token)
    if status != 200 or not isinstance(data, list) or not data:
        return None, ""

    issue = data[0]
    num = int(issue["number"])
    seen_text = str(issue.get("body") or "")

    c_status, comments = gh_request(
        "GET",
        f"{API_BASE}/repos/{target_repo}/issues/{num}/comments?per_page=100",
        token,
    )
    if c_status == 200 and isinstance(comments, list):
        for c in comments:
            seen_text += "\n" + str(c.get("body") or "")

    return num, seen_text


def post_digest_issue(
    target_repo: str,
    label: str,
    hits: list[Hit],
    lookback_days: int,
    warnings: list[str],
    token: str,
) -> str:
    ensure_label(target_repo, label, token)
    existing_num, seen_text = find_existing_watch_issue(target_repo, label, token)

    unseen = [h for h in hits if h.sha not in seen_text]
    if not unseen:
        return f"no_new_shas (all {len(hits)} already recorded in issue #{existing_num})"

    body = format_digest(unseen, lookback_days, warnings)
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    if existing_num is not None:
        status, _ = gh_request(
            "POST",
            f"{API_BASE}/repos/{target_repo}/issues/{existing_num}/comments",
            token,
            {"body": body},
        )
        if 200 <= status < 300:
            return f"commented_on_issue:#{existing_num} ({len(unseen)} new)"
        raise RuntimeError(f"failed commenting on issue #{existing_num}: HTTP {status}")

    status, created = gh_request(
        "POST",
        f"{API_BASE}/repos/{target_repo}/issues",
        token,
        {
            "title": f"[Threat Watch] Upstream ClickFix / LOLBin updates ({today})",
            "body": body,
            "labels": [label],
        },
    )
    if 200 <= status < 300 and isinstance(created, dict):
        return f"created_issue:#{created.get('number')} ({len(unseen)} new)"
    raise RuntimeError(f"failed creating threat-watch issue: HTTP {status}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Minuki upstream ClickFix/LOLBin threat-watch scanner")
    parser.add_argument("--lookback-days", type=int, default=2, help="How many days back to inspect (default: 2)")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "tirion-tools/minuki"))
    parser.add_argument("--label", default="threat-watch")
    parser.add_argument("--open-issue", action="store_true", help="Open or update a GitHub issue when hits are found")
    parser.add_argument("--dry-run", action="store_true", help="Print findings without opening/updating GitHub issues")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or None
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=max(1, args.lookback_days))).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    all_hits: list[Hit] = []
    seen_keys: set[tuple[str, str]] = set()
    warnings: list[str] = []

    for src in SOURCES:
        hits, warn = fetch_source_hits(src, since, token)
        if warn:
            warnings.append(warn)
        for h in hits:
            key = (h.repo, h.sha)
            if key not in seen_keys:
                seen_keys.add(key)
                all_hits.append(h)

    all_hits.sort(key=lambda h: (h.date, h.source), reverse=True)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not all_hits:
        if warnings:
            msg = (
                f"[DEGRADED] Zero matching upstream commits found since {since}, "
                f"but {len(warnings)} source(s) failed:"
            )
            print(msg, file=sys.stderr)
            for w in warnings:
                print(f"  ERROR: {w}", file=sys.stderr)
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as f:
                    f.write(f"## Minuki Threat Watch\n\n{msg}\n\n")
                    for w in warnings:
                        f.write(f"- {w}\n")
            return 1

        msg = f"[ALL CLEAR] Zero matching upstream threat-watch commits since {since}."
        print(msg)
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write(f"## Minuki Threat Watch\n\n{msg}\n")
        return 0

    digest = format_digest(all_hits, args.lookback_days, warnings)
    print(digest)

    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(digest)

    if args.open_issue and not args.dry_run:
        if not token:
            print("ERROR: GITHUB_TOKEN is required when --open-issue is set", file=sys.stderr)
            return 1
        result = post_digest_issue(args.repo, args.label, all_hits, args.lookback_days, warnings, token)
        print(f"Issue action: {result}")

    if warnings:
        print(f"ERROR: {len(warnings)} upstream source(s) failed during threat-watch run.", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

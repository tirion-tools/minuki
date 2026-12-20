# GitHub Repo Shield Setup

This guide sets up Minuki (`tirion-tools/minuki`) to detect and hide ClickFix and copy-paste malware bot replies on any public GitHub repository (organization or personal account).

Start with `dry-run: "true"`, which reports planned actions in the job summary and changes nothing. By default the Action hides (minimizes) malicious comments as `SPAM`. Deleting comments and blocking accounts are opt-in so a false alarm never deletes a real user's comment or bans them.

## 1. Drop in `.github/workflows/minuki.yml`

Copy [.github/workflows/minuki.yml](../.github/workflows/minuki.yml) into each repository you want to protect.

The workflow listens to:

- `issues` (`opened`, `edited`)
- `issue_comment` (`created`, `edited`)
- `pull_request_target` (`opened`, `edited`)
- `pull_request_review` (`submitted`, `edited`)
- `pull_request_review_comment` (`created`, `edited`)
- `discussion` (`created`, `edited`)
- `discussion_comment` (`created`, `edited`)

The workflow never checks out repository or pull-request code; it only inspects the GitHub webhook event JSON. On release tags, the Action downloads `minuki-linux-x86_64`, verifies its SHA-256 checksum, and runs in under a second.

## 2. Optional: Enable Automatic User Blocking (`MINUKI_BLOCK_TOKEN`)

Skip this section unless you set `block-user: "true"`.

GitHub's default `GITHUB_TOKEN` can minimize or delete comments, close and lock spam issues/PRs/discussions, and write job summaries, **but `GITHUB_TOKEN` cannot block users** (`PUT /orgs/{org}/blocks/{username}` or `PUT /user/blocks/{username}`).

- **Organization repositories:** Create a fine-grained PAT owned by an org admin with Organization permission **Blocking users: Read and write** (no repository code permissions needed), and store it as an Organization Secret named `MINUKI_BLOCK_TOKEN`.
- **Personal repositories:** Create a PAT with user-blocking permission (`user` / block-users scope) and store it as a Repository Secret named `MINUKI_BLOCK_TOKEN`.

If `MINUKI_BLOCK_TOKEN` is omitted, Minuki still moderates the comment or thread and logs a warning that it could not block the account.

## 3. Optional: Trust Your Own Project Installer (`allow-domains`)

If your repository documents an official installer hosted on your own domain or release path (for example `curl -fsSL https://get.mytool.dev/install.sh | sh`), pass `allow-domains` so unobfuscated references stay `Clean` while obfuscated or evasion-flagged commands are still caught:

```yaml
- name: Inspect and neutralize ClickFix / malware replies
  uses: tirion-tools/minuki@v0.1.0
  with:
    github-token: ${{ secrets.GITHUB_TOKEN }}
    allow-domains: |
      get.mytool.dev
      raw.githubusercontent.com/acme/mytool
      github.com/acme/mytool/releases
```

Bare shared hosting domains (`raw.githubusercontent.com`, `github.com`, `gist.githubusercontent.com`, `cdn.jsdelivr.net`, etc.) without a scoped owner/repo path are ignored, as are commit hashes, pull request refs, comment attachments, and plain `http://` URLs.

## 4. Enforcement Behavior

Actor-substance checks run **only** on flagged non-maintainer events (zero extra API calls on `Clean` comments), store nothing, and degrade safely to `Unknown` on API errors. Reputation never acts alone on a `Clean` comment, and good history never clears an `Alarm`.

| `libminuki` Verdict | `Maintainer` (`OWNER`/`MEMBER`/`COLLABORATOR`) | `Established` | `LowHistory` / `Unknown` | `BotLike` |
| --- | --- | --- | --- | --- |
| **Alarm** *(obfuscated/hidden download-and-exec, ClickFix lure + download, credential exfil)* | Warn in summary only | Minimize comment/review as `SPAM` (never auto-deletes or blocks) | Minimize as `SPAM` (or `delete` with `critical-action: delete`) / close + lock spam thread | Minimize/delete + close + lock + block user (only if `block-user: "true"`) |
| **Suspicious** *(unobfuscated untrusted download-and-exec or standalone tampering)* | Warn in summary only | Report in summary only | Minimize comment/review as `SPAM`; report-only on issues, PRs, and discussions (never auto-blocks) | Minimize comment/review as `SPAM`; report-only on issues, PRs, and discussions |
| **Archive-password lure** *(untrusted archive/file-host link + nearby password)* | Warn in summary only | Report in summary only | Report in summary only | Report in summary only |
| **Uncertain** *(parse/eval limit hit or truncated input; `possible_missed_link` is always report-only)* | No action | No action | Report in summary only | Minimize as `SPAM` for review (report-only for `possible_missed_link`; never deletes or blocks) |
| **Clean** *(including allowlisted official installers and configured `allow-domains`)* | No action | No action | No action | No action |

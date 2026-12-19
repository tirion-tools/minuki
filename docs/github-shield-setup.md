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

The workflow never checks out repository or pull-request code; it only inspects the GitHub webhook event JSON. On release tags, the Action downloads `minuki-action-linux-x86_64`, verifies its SHA-256 checksum, and runs in under a second.

## 2. Optional: Enable Automatic User Blocking (`MINUKI_BLOCK_TOKEN`)

Skip this section unless you set `block-user: "true"`.

GitHub's default `GITHUB_TOKEN` can minimize or delete comments, close and lock spam issues/PRs/discussions, and write job summaries, **but `GITHUB_TOKEN` cannot block users** (`PUT /orgs/{org}/blocks/{username}` or `PUT /user/blocks/{username}`).

- **Organization repositories:** Create a fine-grained PAT owned by an org admin with Organization permission **Blocking users: Read and write** (no repository code permissions needed), and store it as an Organization Secret named `MINUKI_BLOCK_TOKEN`.
- **Personal repositories:** Create a PAT with user-blocking permission (`user` / block-users scope) and store it as a Repository Secret named `MINUKI_BLOCK_TOKEN`.

If `MINUKI_BLOCK_TOKEN` is omitted, Minuki still moderates the comment or thread and logs a warning that it could not block the account.

## 3. Enforcement Behavior

| Static + Behavioral Verdict | Non-Maintainer (`NONE`, `FIRST_TIMER`, `FIRST_TIME_CONTRIBUTOR`) | Maintainer (`OWNER`, `MEMBER`, `COLLABORATOR`) |
| --- | --- | --- |
| **Critical** (`R1` obfuscated download-and-exec, `R2` malicious `-enc`, `R4` ClickFix + download-and-exec, or `R3` posted `< 90s` after parent opened) | **Minimize comment/review as `SPAM`**, or delete comments with `critical-action: delete` (issues, PRs, and discussions are closed + locked). Block user only with `block-user: "true"`. Write defanged IOC & Trust & Safety report to Job Summary. | **Bypassed** (never deleted or blocked; logged as warning) |
| **High** (unobfuscated untrusted `curl \| sh` / `irm \| iex` posted `> 90s` later, or opened as an untrusted spam issue/PR/discussion) | **Minimize comment/review as `SPAM`** (or close + lock spam issue/PR/discussion for untrusted accounts; no auto-block; maintainer reviews). | **Bypassed** |
| **Medium / Low / Info** (including allowlisted official installers like `rustup`, Homebrew, `uv`, Docker) | No action | No action |

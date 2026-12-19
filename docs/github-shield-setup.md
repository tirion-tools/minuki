# GitHub Repo Shield Setup (`tirion-tools/*`)

This guide sets up `minuki` to **hide malware bot replies** on `tirion-tools/graphein`, `tirion-tools/graphein-tests`, and any other repository.

Start with `dry-run: "true"`, which reports planned actions in the job summary and changes nothing. By default the Action hides (minimizes) malicious comments. Deleting comments and blocking accounts are opt-in, because a false positive would remove a real person's comment or ban them.

## 1. Optional: Create the Org Block Secret (`MINUKI_BLOCK_TOKEN`)

Skip this section unless you plan to set `block-user: "true"`.

GitHub's default `GITHUB_TOKEN` can **delete** and **minimize** comments, close/lock spam issues, and write audit summaries, **but GitHub does not allow `GITHUB_TOKEN` to call `PUT /orgs/{org}/blocks/{username}`**.

To enable automatic org-wide user blocking:

1. Create a token owned by an org admin:
   - **Fine-grained PAT (recommended):** Resource owner = `tirion-tools`, Organization permissions → **Blocking users: Read and write** (no repo code permissions needed).
   - *(Or classic PAT with `admin:org` scope.)*
2. Add it as an **Organization Secret** named `MINUKI_BLOCK_TOKEN` in `tirion-tools` → *Settings → Secrets and variables → Actions*, scoped to public repos (e.g., `graphein`, `graphein-tests`).

If `MINUKI_BLOCK_TOKEN` is omitted, `minuki` still moderates the comment and logs a warning that it could not block the account.

## 2. Drop in `.github/workflows/minuki.yml`

Copy [.github/workflows/minuki.yml](../.github/workflows/minuki.yml) into each protected repository (for example `tirion-tools/graphein/.github/workflows/minuki.yml`).

> **Speed tip:** Tag a release (for example `git tag v0.4.1 && git push --tags`) in `tirion-tools/minuki` so the release workflow publishes `minuki-linux-x86_64` and `minuki-linux-x86_64.sha256`. Once published, the Action downloads, SHA-256 verifies, and runs the prebuilt binary in `< 1 s` instead of compiling Rust on cold cache.

## 3. Enforcement Behavior

| Static + Behavioral Verdict | Non-Maintainer (`NONE`, `FIRST_TIMER`, `FIRST_TIME_CONTRIBUTOR`) | Maintainer (`OWNER`, `MEMBER`, `COLLABORATOR`) |
| --- | --- | --- |
| **Critical** (`R1` obfuscated download-and-exec, `R2` malicious `-enc`, `R4` ClickFix + download-and-exec, or `R3` posted `< 90s` after issue opened) | **Minimize comment as `SPAM`**, or delete it with `critical-action: delete` (issues and discussions are closed + locked). Org-block the user only with `block-user: "true"`. Write defanged IOC & Trust & Safety report to Job Summary | **Bypassed** (never deleted or blocked; logged as warning) |
| **High** (unobfuscated untrusted `curl \| sh` / `irm \| iex` posted `> 90s` later, or opened as an untrusted spam issue/discussion) | **Minimize comment as `SPAM`** (or close + lock spam issue/discussion for untrusted accounts; no auto-block; maintainer reviews) | **Bypassed** |
| **Medium / Low / Info** (including allowlisted official installers like `rustup`, `brew`, `uv`) | No action | No action |

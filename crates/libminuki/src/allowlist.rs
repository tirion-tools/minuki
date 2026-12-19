/// Curated, auditable allowlist of well-known official developer installer URLs.
///
/// Allowlist entries ONLY exempt **unobfuscated** download-and-execute commands
/// over HTTPS without evasion flags or Defender/credential tampering.
struct AllowlistEntry {
    host: &'static str,
    /// Empty slice means any path on this dedicated installer host is allowed.
    /// Entries ending in `/` match as a directory prefix; all others must match exactly.
    path_prefixes: &'static [&'static str],
}

const ALLOWLIST: &[AllowlistEntry] = &[
    AllowlistEntry {
        host: "sh.rustup.rs",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "get.docker.com",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "get.scoop.sh",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "scoop.sh",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "get.pnpm.io",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "get.sdkman.io",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "get.volta.sh",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "get.k3s.io",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "k3s.io",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "mise.run",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "foundry.paradigm.xyz",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "install.python-poetry.org",
        path_prefixes: &[],
    },
    AllowlistEntry {
        host: "bun.sh",
        path_prefixes: &["/install", "/install.ps1"],
    },
    AllowlistEntry {
        host: "astral.sh",
        path_prefixes: &["/uv/"],
    },
    AllowlistEntry {
        host: "deno.land",
        path_prefixes: &["/install.sh", "/install.ps1", "/x/install/"],
    },
    AllowlistEntry {
        host: "nixos.org",
        path_prefixes: &["/nix/install"],
    },
    AllowlistEntry {
        host: "starship.rs",
        path_prefixes: &["/install.sh"],
    },
    AllowlistEntry {
        host: "community.chocolatey.org",
        path_prefixes: &["/install.ps1"],
    },
    AllowlistEntry {
        host: "tailscale.com",
        path_prefixes: &["/install.sh"],
    },
    AllowlistEntry {
        host: "ollama.com",
        path_prefixes: &["/install.sh"],
    },
    AllowlistEntry {
        host: "zed.dev",
        path_prefixes: &["/install.sh"],
    },
    AllowlistEntry {
        host: "claude.ai",
        path_prefixes: &["/install.sh", "/install.ps1"],
    },
    AllowlistEntry {
        host: "get.helm.sh",
        path_prefixes: &["/"],
    },
    AllowlistEntry {
        host: "get.rvm.io",
        path_prefixes: &[],
    },
];

/// Official installer repositories on `raw.githubusercontent.com` (lowercase `owner/repo`).
/// Matched together with a trusted ref: see `is_allowlisted_github_raw`.
const ALLOWLISTED_GITHUB_REPOS: &[&str] = &[
    "homebrew/install",
    "nvm-sh/nvm",
    "creationix/nvm",
    "ohmyzsh/ohmyzsh",
    "rust-lang/rustup",
    "helm/helm",
];

pub(crate) const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "v.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "ow.ly",
    "tiny.cc",
    "s.id",
    "clck.ru",
    "goo.gl",
    "short.io",
];

pub(crate) const PASTE_OR_RAW_HOSTS: &[&str] = &[
    "pastebin.com",
    "paste.ee",
    "rentry.co",
    "rentry.org",
    "dpaste.org",
    "dpaste.com",
    "hastebin.com",
    "ix.io",
    "sprunge.us",
    "transfer.sh",
    "catbox.moe",
    "files.catbox.moe",
    "0x0.st",
    "termbin.com",
    "gist.githubusercontent.com",
    "raw.githubusercontent.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
];

/// Returns true if `(scheme, host, path)` matches a curated official installer over HTTPS.
pub(crate) fn is_allowlisted_installer(scheme: &str, host_lower: &str, path: &str) -> bool {
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let path = path.split(['?', '#']).next().unwrap_or("");
    if !is_canonical_path(path) {
        return false;
    }
    if host_lower == "raw.githubusercontent.com" {
        return is_allowlisted_github_raw(path);
    }
    if matches!(host_lower, "deb.nodesource.com" | "rpm.nodesource.com") {
        return is_nodesource_setup_path(path);
    }
    ALLOWLIST.iter().any(|entry| {
        entry.host == host_lower
            && (entry.path_prefixes.is_empty()
                || entry.path_prefixes.iter().any(|p| {
                    if p.ends_with('/') {
                        path.starts_with(p)
                    } else {
                        path == *p
                    }
                }))
    })
}

/// Clients resolve `.`/`..` segments before sending the request, and servers may decode `%2e`,
/// so a path containing either cannot be compared with a prefix. No official installer uses them.
fn is_canonical_path(path: &str) -> bool {
    !path.contains(['%', '\\']) && !path.split('/').any(|seg| seg == "." || seg == "..")
}

/// GitHub serves commits from *any fork* through the parent repository's path, and pull requests
/// through `refs/pull/N`. Only branches and release tags are controlled by the repository itself.
fn is_allowlisted_github_raw(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let mut parts = lower.trim_start_matches('/').splitn(3, '/');
    let (Some(owner), Some(repo), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if !ALLOWLISTED_GITHUB_REPOS.contains(&format!("{owner}/{repo}").as_str()) {
        return false;
    }
    let (rest, branch_ok, tag_ok) = if let Some(r) = rest.strip_prefix("refs/heads/") {
        (r, true, false)
    } else if let Some(r) = rest.strip_prefix("refs/tags/") {
        (r, false, true)
    } else {
        (rest, true, true)
    };
    let Some((git_ref, file)) = rest.split_once('/') else {
        return false;
    };
    let is_branch = matches!(git_ref, "head" | "main" | "master");
    !file.is_empty() && ((branch_ok && is_branch) || (tag_ok && is_version_tag(git_ref)))
}

/// `v0.40.1` or `1.28.0`. Requires dots, so a hex commit hash can never match.
fn is_version_tag(git_ref: &str) -> bool {
    let parts: Vec<&str> = git_ref.strip_prefix('v').unwrap_or(git_ref).split('.').collect();
    (2..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Official NodeSource setup scripts: `/setup_18.x`, `/setup_22.x`, `/setup_lts.x`, `/setup_current.x`.
fn is_nodesource_setup_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/setup_") else {
        return false;
    };
    let Some(ver) = rest.strip_suffix(".x") else {
        return false;
    };
    matches!(ver, "lts" | "current")
        || (!ver.is_empty() && ver.len() <= 3 && ver.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn is_webhook_sink(host_lower: &str, path_lower: &str) -> bool {
    if (host_lower == "discord.com" || host_lower == "discordapp.com")
        && path_lower.starts_with("/api/webhooks")
    {
        return true;
    }
    if host_lower == "api.telegram.org" && path_lower.starts_with("/bot") {
        return true;
    }
    matches!(
        host_lower,
        "webhook.site" | "requestbin.net" | "pipedream.net"
    ) || host_lower.ends_with(".pipedream.net")
        || host_lower.ends_with(".ngrok-free.app")
        || host_lower.ends_with(".ngrok.io")
        || host_lower.ends_with(".trycloudflare.com")
}

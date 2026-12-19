/// Curated, auditable allowlist of well-known official developer installer URLs.
///
/// Allowlist entries ONLY exempt **unobfuscated** download-and-execute commands
/// over HTTPS without evasion flags or Defender/credential tampering.
struct AllowlistEntry {
    host: &'static str,
    /// Empty slice means any path on this dedicated installer host is allowed.
    /// Non-empty slice requires the URL path to start with one of these prefixes.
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
        path_prefixes: &["/install"],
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
    // Multi-tenant raw host: ONLY exact official installer repositories
    AllowlistEntry {
        host: "raw.githubusercontent.com",
        path_prefixes: &[
            "/Homebrew/install/",
            "/nvm-sh/nvm/",
            "/creationix/nvm/",
            "/ohmyzsh/ohmyzsh/",
            "/rust-lang/rustup/",
            "/helm/helm/",
        ],
    },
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
    for entry in ALLOWLIST {
        if entry.host == host_lower {
            if entry.path_prefixes.is_empty() {
                return true;
            }
            if entry.path_prefixes.iter().any(|p| path.starts_with(p)) {
                return true;
            }
        }
    }
    false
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

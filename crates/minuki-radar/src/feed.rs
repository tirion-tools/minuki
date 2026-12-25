//! Signed static advisory feed downloader & local cache (`minuki-advisories-v1.json` + `.sig`).
//!
//! Uses the same Ed25519 trust root as `minuki update`, strictly allowlisted HTTPS hosts,
//! zero device telemetry, and monotonic anti-rollback protection.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use minuki_intel::{ADVISORY_SIGNATURE_DOMAIN, AdvisoryFeed, builtin_baseline_feed};
use ring::signature::{Ed25519KeyPair, KeyPair};

/// Minuki release Ed25519 verifying public key (same trust root as `minuki update`).
pub const ADVISORY_PUBKEY_B64: &str = "rRt+nmmj+eedP7EPjE8GjWkX9ZJ0R05ChlGLKnCIF0s=";

/// Default rolling signed advisory release URLs (static public GitHub Release artifacts).
pub const DEFAULT_FEED_URL: &str =
    "https://github.com/tirion-tools/minuki/releases/download/advisories-latest/minuki-advisories-v1.json";
pub const DEFAULT_SIG_URL: &str =
    "https://github.com/tirion-tools/minuki/releases/download/advisories-latest/minuki-advisories-v1.json.sig";

const MAX_FEED_DOWNLOAD_BYTES: u64 = 4 * 1024 * 1024;
const ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Load the best available advisory feed:
/// 1. Explicit `--feed <path>` file (unsigned local/test override), or
/// 2. Verified cached signed feed in `~/.config/minuki/advisories/` merged with the
///    built-in baseline feed, or
/// 3. Built-in offline baseline feed.
pub fn load_effective_feed(explicit_path: Option<&Path>) -> Result<AdvisoryFeed, String> {
    if let Some(p) = explicit_path {
        let bytes = std::fs::read(p).map_err(|e| format!("failed to read {}: {e}", p.display()))?;
        let loaded = AdvisoryFeed::load_unsigned(&bytes).map_err(|e| e.to_string())?;
        return Ok(merge_with_baseline(loaded));
    }

    if let Some((feed_path, sig_path)) = default_cache_paths() {
        if feed_path.exists() && sig_path.exists() {
            if let (Ok(raw), Ok(sig_bytes), Ok(pk)) = (
                std::fs::read(&feed_path),
                read_sig_file(&sig_path),
                decode_pubkey(),
            ) {
                if let Ok(verified) = AdvisoryFeed::verify_and_load(&raw, &sig_bytes, &pk, 0) {
                    return Ok(merge_with_baseline(verified));
                }
            }
        }
    }

    Ok(builtin_baseline_feed())
}

/// Download, strictly verify (Ed25519 + monotonic anti-rollback), and cache the latest
/// signed `minuki-advisories-v1.json` + `.sig`.
pub fn update_signed_feed() -> Result<AdvisoryFeed, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let pk = decode_pubkey()?;
    let (feed_path, sig_path) =
        default_cache_paths().ok_or_else(|| "cannot resolve user config directory".to_string())?;

    // Enforce monotonic anti-rollback against any previously cached signed feed.
    let min_created_unix = if feed_path.exists() && sig_path.exists() {
        std::fs::read(&feed_path)
            .ok()
            .and_then(|raw| {
                let sig = read_sig_file(&sig_path).ok()?;
                AdvisoryFeed::verify_and_load(&raw, &sig, &pk, 0).ok()
            })
            .map(|f| f.created_unix)
            .unwrap_or(0)
    } else {
        0
    };

    let raw = fetch_allowlisted_https(DEFAULT_FEED_URL, MAX_FEED_DOWNLOAD_BYTES)?;
    let sig_raw = fetch_allowlisted_https(DEFAULT_SIG_URL, 1024)?;
    let sig = parse_sig_bytes(&sig_raw)?;

    let verified = AdvisoryFeed::verify_and_load(&raw, &sig, &pk, min_created_unix)
        .map_err(|e| e.to_string())?;

    if let Some(parent) = feed_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create cache dir: {e}"))?;
    }
    std::fs::write(&feed_path, &raw).map_err(|e| format!("write cached feed: {e}"))?;
    std::fs::write(&sig_path, &sig_raw).map_err(|e| format!("write cached sig: {e}"))?;

    Ok(merge_with_baseline(verified))
}

/// Sign `input_json` using a base64-encoded PKCS#8 Ed25519 key (matching `MINUKI_RELEASE_SIGNING_KEY`),
/// immediately cross-verify with `minuki-intel`'s `ed25519-dalek` verifier, and write base64 signature.
pub fn sign_feed_with_pkcs8_b64(
    input_json: &Path,
    output_sig: &Path,
    pkcs8_b64: &str,
) -> Result<(), String> {
    let raw = std::fs::read(input_json)
        .map_err(|e| format!("read {}: {e}", input_json.display()))?;
    // Ensure input is valid schema v1 JSON before signing.
    let _ = AdvisoryFeed::load_unsigned(&raw).map_err(|e| e.to_string())?;

    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(pkcs8_b64.trim())
        .map_err(|e| format!("decode Ed25519 signing key: {e}"))?;
    let kp = if key_bytes.len() == 32 {
        Ed25519KeyPair::from_seed_unchecked(&key_bytes)
            .map_err(|_| "invalid 32-byte Ed25519 signing seed".to_string())?
    } else {
        Ed25519KeyPair::from_pkcs8(&key_bytes)
            .map_err(|_| "invalid Ed25519 PKCS#8 signing key".to_string())?
    };

    let mut msg = Vec::with_capacity(ADVISORY_SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(ADVISORY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&raw);
    let sig = kp.sign(&msg);
    let sig_bytes: [u8; 64] = sig
        .as_ref()
        .try_into()
        .map_err(|_| "unexpected Ed25519 signature length".to_string())?;
    let pub_bytes: [u8; 32] = kp
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "unexpected Ed25519 public key length".to_string())?;

    // Cross-verify our `ring` signature with `ed25519-dalek` strict verification before writing!
    AdvisoryFeed::verify_and_load(&raw, &sig_bytes, &pub_bytes, 0)
        .map_err(|e| format!("self-verification failed: {e}"))?;

    let b64_sig = base64::engine::general_purpose::STANDARD.encode(sig_bytes);
    std::fs::write(output_sig, format!("{b64_sig}\n"))
        .map_err(|e| format!("write {}: {e}", output_sig.display()))?;
    Ok(())
}

fn merge_with_baseline(mut live: AdvisoryFeed) -> AdvisoryFeed {
    let base = builtin_baseline_feed();
    let existing: HashSet<String> = live.advisories.iter().map(|a| a.id.clone()).collect();
    for entry in base.advisories {
        if !existing.contains(&entry.id) {
            live.advisories.push(entry);
        }
    }
    live
}

fn default_cache_paths() -> Option<(PathBuf, PathBuf)> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    let dir = base.join("minuki").join("advisories");
    Some((
        dir.join("minuki-advisories-v1.json"),
        dir.join("minuki-advisories-v1.json.sig"),
    ))
}

fn decode_pubkey() -> Result<[u8; 32], String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(ADVISORY_PUBKEY_B64)
        .map_err(|e| format!("invalid embedded pubkey: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "embedded pubkey must be 32 bytes".to_string())
}

fn read_sig_file(path: &Path) -> Result<[u8; 64], String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    parse_sig_bytes(&raw)
}

fn parse_sig_bytes(raw: &[u8]) -> Result<[u8; 64], String> {
    if raw.len() == 64 {
        return raw.try_into().map_err(|_| "invalid sig length".to_string());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "signature must be 64 raw bytes or base64 text".to_string())?
        .trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|e| format!("invalid base64 signature: {e}"))?;
    decoded
        .try_into()
        .map_err(|_| "decoded signature must be 64 bytes".to_string())
}

fn fetch_allowlisted_https(initial_url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut current = initial_url.to_string();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .new_agent();

    for _ in 0..5 {
        let parsed = url::Url::parse(&current).map_err(|e| format!("bad URL: {e}"))?;
        if parsed.scheme() != "https" {
            return Err("refusing non-HTTPS advisory download".to_string());
        }
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        if !ALLOWED_HOSTS.contains(&host.as_str()) {
            return Err(format!("refusing advisory host outside allowlist: {host}"));
        }

        let resp = agent
            .get(&current)
            .header("User-Agent", "minuki-radar/0.5")
            .call()
            .map_err(|e| format!("HTTPS download failed: {e}"))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "redirect without Location header".to_string())?;
            current = parsed
                .join(loc)
                .map_err(|e| format!("bad redirect URL: {e}"))?
                .to_string();
            continue;
        }
        if status != 200 {
            return Err(format!("advisory server returned HTTP {status}"));
        }
        let mut out = Vec::new();
        resp.into_body()
            .into_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("read response failed: {e}"))?;
        if out.len() as u64 > max_bytes {
            return Err("advisory download exceeded size limit".to_string());
        }
        return Ok(out);
    }

    Err("too many redirects while downloading advisory feed".to_string())
}

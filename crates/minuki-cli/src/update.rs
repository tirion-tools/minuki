use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use clap::ValueEnum;
use ring::digest::{Context as Sha256Context, SHA256};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use url::Url;

const USER_AGENT: &str = concat!("minuki-updater/", env!("CARGO_PKG_VERSION"));
const MANIFEST_DOMAIN_PREFIX: &[u8] = b"minuki-release-manifest-v1\n";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_SIG_BYTES: u64 = 4 * 1024;
const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

/// Embedded release signing public keys (32-byte raw Ed25519 keys, base64-encoded).
/// Keeping a slice allows seamless key rotation across releases without breaking older updaters.
const RELEASE_PUBKEYS_B64: &[(&str, &str)] = &[(
    "minuki-2026-primary",
    "rRt+nmmj+eedP7EPjE8GjWkX9ZJ0R05ChlGLKnCIF0s=",
)];

const ALLOWED_HTTPS_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdaterMode {
    /// Weekly check + desktop notification; user runs `minuki update` to apply
    Check,
    /// Weekly signature-verified download, atomic swap, and minuki-guard restart
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
        let mut parts = trimmed.split('.');
        let major = parts
            .next()
            .and_then(|p| p.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid SemVer '{raw}'"))?;
        let minor = parts
            .next()
            .and_then(|p| p.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid SemVer '{raw}'"))?;
        let patch = parts
            .next()
            .and_then(|p| p.parse::<u64>().ok())
            .ok_or_else(|| format!("invalid SemVer '{raw}'"))?;
        if parts.next().is_some() {
            return Err(format!("invalid SemVer '{raw}' (extra components)"));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestAsset {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema: u32,
    pub version: String,
    pub tag: String,
    pub published_at: String,
    pub assets: Vec<ManifestAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestSignature {
    pub key_id: String,
    pub algorithm: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub repo: String,
    pub target_tag: Option<String>,
    pub check_only: bool,
    pub notify: bool,
    pub allow_downgrade: bool,
    pub json: bool,
    pub install_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutcome {
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub update_available: bool,
    pub applied: bool,
    pub install_kind: String,
    pub downloaded_deb: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallKind {
    UserLocal,
    SystemPackageDeb,
    ReadOnlySystem,
}

impl InstallKind {
    fn as_str(self) -> &'static str {
        match self {
            InstallKind::UserLocal => "user_local",
            InstallKind::SystemPackageDeb => "system_deb",
            InstallKind::ReadOnlySystem => "readonly_system",
        }
    }
}

/// Sign all release assets inside `dir` into `minuki-<tag>-manifest.json` + `.sig` using
/// a base64-encoded 32-byte Ed25519 seed (`MINUKI_RELEASE_SIGNING_KEY`).
pub fn sign_release_manifest(
    tag: &str,
    dir: &Path,
    seed_b64: &str,
    key_id: &str,
) -> Result<(PathBuf, PathBuf, String), String> {
    let ver = SemVer::parse(tag)?;
    let expected_tag = format!("v{ver}");
    if tag != expected_tag {
        return Err(format!("tag must be canonical '{expected_tag}', got '{tag}'"));
    }

    let seed = BASE64
        .decode(seed_b64.trim())
        .map_err(|e| format!("invalid base64 signing seed: {e}"))?;
    if seed.len() != 32 {
        return Err(format!(
            "Ed25519 signing seed must be exactly 32 bytes, got {}",
            seed.len()
        ));
    }
    let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| "failed to construct Ed25519 keypair from seed".to_string())?;
    let pubkey_b64 = BASE64.encode(keypair.public_key().as_ref());

    let manifest_name = format!("minuki-{tag}-manifest.json");
    let sig_name = format!("{manifest_name}.sig");

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)
        .map_err(|e| format!("failed to read asset directory {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("failed to iterate dir: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == manifest_name || name == sig_name || name.ends_with(".sha256") {
            continue;
        }
        entries.push((name.to_string(), path));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if entries.is_empty() {
        return Err(format!("no release assets found in {}", dir.display()));
    }

    let mut assets = Vec::with_capacity(entries.len());
    for (name, path) in entries {
        let (sha256, size) = sha256_file(&path)?;
        assets.push(ManifestAsset { name, sha256, size });
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let manifest = ReleaseManifest {
        schema: MANIFEST_SCHEMA_VERSION,
        version: ver.to_string(),
        tag: expected_tag,
        published_at: format!("{now_secs}"),
        assets,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed to serialize manifest: {e}"))?;
    let signed_payload = domain_separated_payload(&manifest_bytes);
    let sig_bytes = keypair.sign(&signed_payload);
    let sig_env = ManifestSignature {
        key_id: key_id.to_string(),
        algorithm: "ed25519".to_string(),
        signature_b64: BASE64.encode(sig_bytes.as_ref()),
    };
    let sig_json = serde_json::to_vec_pretty(&sig_env)
        .map_err(|e| format!("failed to serialize signature envelope: {e}"))?;

    // Self-verify immediately before writing to disk.
    verify_manifest_with_pubkeys(
        &manifest_bytes,
        &sig_json,
        &manifest.tag,
        &[(key_id, pubkey_b64.as_str())],
    )?;

    let manifest_path = dir.join(&manifest_name);
    let sig_path = dir.join(&sig_name);
    fs::write(&manifest_path, &manifest_bytes)
        .map_err(|e| format!("failed to write {}: {e}", manifest_path.display()))?;
    fs::write(&sig_path, &sig_json)
        .map_err(|e| format!("failed to write {}: {e}", sig_path.display()))?;

    Ok((manifest_path, sig_path, pubkey_b64))
}

fn domain_separated_payload(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + manifest_bytes.len());
    out.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
    out.extend_from_slice(manifest_bytes);
    out
}

/// Cryptographically verify a downloaded manifest + signature envelope against embedded pubkeys,
/// and validate schema, canonical tag, unique asset names, and valid SHA-256 hex digests.
pub fn verify_manifest_bytes(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    expected_tag: &str,
) -> Result<ReleaseManifest, String> {
    verify_manifest_with_pubkeys(manifest_bytes, sig_bytes, expected_tag, RELEASE_PUBKEYS_B64)
}

pub fn verify_manifest_with_pubkeys(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    expected_tag: &str,
    pubkeys_b64: &[(&str, &str)],
) -> Result<ReleaseManifest, String> {
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("release manifest exceeds 64 KiB cap".to_string());
    }
    if sig_bytes.len() as u64 > MAX_SIG_BYTES {
        return Err("release signature exceeds 4 KiB cap".to_string());
    }

    let sig_env: ManifestSignature = serde_json::from_slice(sig_bytes)
        .map_err(|e| format!("invalid manifest signature JSON: {e}"))?;
    if sig_env.algorithm != "ed25519" {
        return Err(format!(
            "unsupported manifest signature algorithm '{}'",
            sig_env.algorithm
        ));
    }
    let raw_sig = BASE64
        .decode(sig_env.signature_b64.trim())
        .map_err(|e| format!("invalid base64 signature: {e}"))?;
    if raw_sig.len() != 64 {
        return Err(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            raw_sig.len()
        ));
    }

    let pubkey_b64 = pubkeys_b64
        .iter()
        .find(|(id, _)| *id == sig_env.key_id)
        .map(|(_, pk)| *pk)
        .ok_or_else(|| format!("untrusted signing key_id '{}'", sig_env.key_id))?;
    let raw_pk = BASE64
        .decode(pubkey_b64)
        .map_err(|e| format!("corrupt embedded public key: {e}"))?;

    let signed_payload = domain_separated_payload(manifest_bytes);
    UnparsedPublicKey::new(&ED25519, &raw_pk)
        .verify(&signed_payload, &raw_sig)
        .map_err(|_| {
            "Ed25519 release manifest signature verification FAILED — refusing untrusted update"
                .to_string()
        })?;

    let manifest: ReleaseManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("invalid release manifest JSON: {e}"))?;
    if manifest.schema != MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported release manifest schema version {}",
            manifest.schema
        ));
    }
    let parsed_ver = SemVer::parse(&manifest.version)?;
    let canonical_tag = format!("v{parsed_ver}");
    if manifest.tag != canonical_tag {
        return Err(format!(
            "manifest tag '{}' does not match version '{}'",
            manifest.tag, manifest.version
        ));
    }
    if manifest.tag != expected_tag {
        return Err(format!(
            "manifest tag '{}' does not match requested release tag '{}' (possible swap attack)",
            manifest.tag, expected_tag
        ));
    }

    let mut seen_names = BTreeSet::new();
    for asset in &manifest.assets {
        if asset.name.is_empty()
            || asset.name.contains('/')
            || asset.name.contains('\\')
            || asset.name.contains("..")
            || asset.name.contains('\0')
        {
            return Err(format!("unsafe asset filename '{}' in manifest", asset.name));
        }
        if !seen_names.insert(asset.name.as_str()) {
            return Err(format!("duplicate asset '{}' in manifest", asset.name));
        }
        if asset.size == 0 || asset.size > MAX_BINARY_BYTES {
            return Err(format!(
                "asset '{}' size {} outside allowed bounds",
                asset.name, asset.size
            ));
        }
        if asset.sha256.len() != 64 || !asset.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid sha256 digest for asset '{}'", asset.name));
        }
    }

    Ok(manifest)
}

/// Validate that a URL is strictly HTTPS (port 443, no userinfo) on our GitHub host allowlist.
pub fn validate_updater_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid updater URL '{raw}': {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "refusing non-HTTPS updater URL scheme '{}'",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("refusing updater URL with embedded credentials".to_string());
    }
    if let Some(port) = parsed.port()
        && port != 443
    {
        return Err(format!("refusing non-443 port {port} in updater URL"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "updater URL missing host".to_string())?
        .to_ascii_lowercase();
    if !ALLOWED_HTTPS_HOSTS.contains(&host.as_str()) {
        return Err(format!(
            "refusing updater request to untrusted host '{host}'"
        ));
    }
    Ok(parsed)
}

fn validate_repo_slug(repo: &str) -> Result<(&str, &str), String> {
    let (owner, name) = repo
        .split_once('/')
        .ok_or_else(|| format!("invalid repo slug '{repo}' (expected owner/name)"))?;
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !s.contains("..")
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(format!("unsafe repo slug '{repo}'"));
    }
    Ok((owner, name))
}

fn build_hardened_agent() -> ureq::Agent {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(60)))
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .build(),
        )
        .build()
        .new_agent()
}

/// Perform a strictly allowlisted HTTPS GET with manual redirect validation on every hop.
fn https_get_allowlisted(
    agent: &ureq::Agent,
    initial_url: &str,
    accept: &str,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let mut current = validate_updater_url(initial_url)?;
    for hop in 0..=MAX_REDIRECT_HOPS {
        let resp = agent
            .get(current.as_str())
            .header("User-Agent", USER_AGENT)
            .header("Accept", accept)
            .call()
            .map_err(|e| format!("HTTPS GET {} failed: {e}", current.as_str()))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECT_HOPS {
                return Err("too many redirects while fetching release asset".to_string());
            }
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "redirect response missing Location header".to_string())?;
            let next = current
                .join(loc)
                .map_err(|e| format!("invalid redirect Location '{loc}': {e}"))?;
            current = validate_updater_url(next.as_str())?;
            continue;
        }
        if status != 200 {
            return Err(format!(
                "unexpected HTTP {status} from {}",
                current.host_str().unwrap_or("host")
            ));
        }
        return Ok(resp);
    }
    Err("redirect loop aborted".to_string())
}

fn fetch_bounded_bytes(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let resp = https_get_allowlisted(agent, url, accept)?;
    let mut reader = resp.into_body().into_reader().take(max_bytes + 1);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading response body: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("response exceeded {max_bytes}-byte safety cap"));
    }
    Ok(buf)
}

/// Stream an asset to `dest_path`, enforcing exact byte length and SHA-256 digest before returning.
fn download_and_verify_asset(
    agent: &ureq::Agent,
    url: &str,
    asset: &ManifestAsset,
    dest_path: &Path,
) -> Result<(), String> {
    let resp = https_get_allowlisted(agent, url, "application/octet-stream")?;
    let mut reader = resp.into_body().into_reader().take(asset.size + 1);
    let mut file = File::create(dest_path)
        .map_err(|e| format!("failed creating staged file {}: {e}", dest_path.display()))?;
    let mut hasher = Sha256Context::new(&SHA256);
    let mut total: u64 = 0;
    let mut chunk = [0u8; 32 * 1024];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("failed reading asset {}: {e}", asset.name))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > asset.size {
            let _ = fs::remove_file(dest_path);
            return Err(format!(
                "asset '{}' exceeded manifest size ({} bytes)",
                asset.name, asset.size
            ));
        }
        hasher.update(&chunk[..n]);
        file.write_all(&chunk[..n])
            .map_err(|e| format!("failed writing staged asset {}: {e}", asset.name))?;
    }
    file.sync_all()
        .map_err(|e| format!("failed syncing staged asset {}: {e}", asset.name))?;

    if total != asset.size {
        let _ = fs::remove_file(dest_path);
        return Err(format!(
            "asset '{}' size mismatch: expected {} bytes, got {total}",
            asset.name, asset.size
        ));
    }
    let actual_hex = hex_lower(hasher.finish().as_ref());
    if !actual_hex.eq_ignore_ascii_case(&asset.sha256) {
        let _ = fs::remove_file(dest_path);
        return Err(format!(
            "asset '{}' SHA-256 mismatch: expected {}, got {actual_hex}",
            asset.name, asset.sha256
        ));
    }
    Ok(())
}

fn parse_latest_release_redirect_tag(
    base_url: &Url,
    location: &str,
    owner: &str,
    name: &str,
) -> Result<String, String> {
    let next = base_url
        .join(location)
        .map_err(|e| format!("invalid latest-release redirect Location '{location}': {e}"))?;
    let validated = validate_updater_url(next.as_str())?;
    if !validated
        .host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
    {
        return Err("latest-release redirect left github.com".to_string());
    }
    let prefix = format!("/{owner}/{name}/releases/tag/");
    let path = validated.path();
    if path.len() <= prefix.len() || !path[..prefix.len()].eq_ignore_ascii_case(&prefix) {
        return Err(format!("unexpected latest-release redirect path '{path}'"));
    }
    let raw_tag = path[prefix.len()..].trim_end_matches('/');
    if raw_tag.contains('/') {
        return Err(format!("unexpected nested tag path '{raw_tag}'"));
    }
    let parsed = SemVer::parse(raw_tag)?;
    Ok(format!("v{parsed}"))
}

fn resolve_latest_tag_via_redirect(
    agent: &ureq::Agent,
    owner: &str,
    name: &str,
) -> Result<String, String> {
    let latest_url = format!("https://github.com/{owner}/{name}/releases/latest");
    let parsed_url = validate_updater_url(&latest_url)?;
    let resp = agent
        .head(parsed_url.as_str())
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("HEAD {latest_url} failed: {e}"))?;
    let status = resp.status().as_u16();
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(format!("expected redirect from releases/latest, got HTTP {status}"));
    }
    let loc = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "releases/latest redirect missing Location header".to_string())?;
    parse_latest_release_redirect_tag(&parsed_url, loc, owner, name)
}

fn resolve_latest_tag(agent: &ureq::Agent, owner: &str, name: &str) -> Result<String, String> {
    // Prefer `HEAD https://github.com/<owner>/<repo>/releases/latest` (302 -> .../releases/tag/vX.Y.Z)
    // so users behind shared VPN/NAT IPs never exhaust GitHub's 60 req/hr unauthenticated API limit.
    if let Ok(tag) = resolve_latest_tag_via_redirect(agent, owner, name) {
        return Ok(tag);
    }
    let api_url = format!("https://api.github.com/repos/{owner}/{name}/releases/latest");
    let raw = fetch_bounded_bytes(
        agent,
        &api_url,
        "application/vnd.github+json",
        MAX_MANIFEST_BYTES,
    )?;
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid GitHub release JSON: {e}"))?;
    let tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "GitHub release JSON missing tag_name".to_string())?;
    let parsed = SemVer::parse(tag)?;
    Ok(format!("v{parsed}"))
}

/// Check if an existing executable is managed by dpkg/system root paths rather than user-writable.
fn detect_install_kind(exe_path: &Path) -> InstallKind {
    #[cfg(target_os = "linux")]
    {
        let canonical = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
        if let Ok(out) = Command::new("dpkg-query")
            .args(["-S"])
            .arg(&canonical)
            .output()
            && out.status.success()
        {
            return InstallKind::SystemPackageDeb;
        }
    }

    let Some(parent) = exe_path.parent() else {
        return InstallKind::ReadOnlySystem;
    };
    if is_dir_writable(parent) {
        InstallKind::UserLocal
    } else {
        InstallKind::ReadOnlySystem
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".minuki-write-probe-{}", std::process::id()));
    match File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn refuse_symlink_target(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to overwrite symlink target {}",
            path.display()
        )),
        Ok(_) | Err(_) => Ok(()),
    }
}

fn create_private_staging_dir(parent: &Path) -> Result<PathBuf, String> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = parent.join(format!(".minuki-update-{}-{stamp}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("failed creating private staging dir {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(&dir)
            .map_err(|e| format!("failed creating staging dir {}: {e}", dir.display()))?;
    }
    Ok(dir)
}

#[cfg(unix)]
fn set_executable_mode(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("failed setting 0755 on {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_executable_mode(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Smoke-test a newly downloaded & verified `minuki` binary before swapping it into place.
fn smoke_test_staged_minuki(staged_bin: &Path, expected_version: &str) -> Result<(), String> {
    let out = Command::new(staged_bin)
        .arg("--version")
        .env_clear()
        .output()
        .map_err(|e| format!("staged binary smoke test failed to spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "staged binary smoke test exited with {}",
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.contains(expected_version) {
        return Err(format!(
            "staged binary --version '{}' did not match manifest version '{expected_version}'",
            stdout.trim()
        ));
    }
    Ok(())
}

fn platform_asset_names() -> Result<(&'static str, &'static str), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Ok(("minuki-linux-x86_64", "minuki-guard-linux-x86_64"))
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Ok(("minuki-windows-x86_64.exe", "minuki-guard-windows-x86_64.exe"))
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64")
    )))]
    {
        Err("prebuilt self-update binaries are currently published for linux-x86_64 and windows-x86_64".to_string())
    }
}

fn cli_binary_name() -> &'static str {
    #[cfg(windows)]
    {
        "minuki.exe"
    }
    #[cfg(not(windows))]
    {
        "minuki"
    }
}

fn guard_binary_name() -> &'static str {
    #[cfg(windows)]
    {
        "minuki-guard.exe"
    }
    #[cfg(not(windows))]
    {
        "minuki-guard"
    }
}

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateOutcome, String> {
    let (owner, name) = validate_repo_slug(&opts.repo)?;
    let current_ver = SemVer::parse(env!("CARGO_PKG_VERSION"))?;
    let exe_path = env::current_exe()
        .map_err(|e| format!("could not locate current executable: {e}"))?;
    let install_dir = match &opts.install_dir {
        Some(dir) => dir.clone(),
        None => exe_path
            .parent()
            .ok_or_else(|| "current executable has no parent directory".to_string())?
            .to_path_buf(),
    };
    let install_kind = if opts.install_dir.is_some() {
        InstallKind::UserLocal
    } else {
        detect_install_kind(&exe_path)
    };

    // Clean up any leftover Windows `.old` files from a prior self-update.
    let _ = fs::remove_file(install_dir.join(format!("{}.old", cli_binary_name())));
    let _ = fs::remove_file(install_dir.join(format!("{}.old", guard_binary_name())));

    let agent = build_hardened_agent();
    let tag = match &opts.target_tag {
        Some(t) => format!("v{}", SemVer::parse(t)?),
        None => resolve_latest_tag(&agent, owner, name)?,
    };

    let base_dl = format!("https://github.com/{owner}/{name}/releases/download/{tag}");
    let manifest_url = format!("{base_dl}/minuki-{tag}-manifest.json");
    let sig_url = format!("{manifest_url}.sig");

    let manifest_bytes = fetch_bounded_bytes(
        &agent,
        &manifest_url,
        "application/octet-stream",
        MAX_MANIFEST_BYTES,
    )
    .map_err(|e| {
        format!(
            "failed fetching signed manifest for {tag} ({e}); releases prior to v0.4.0 do not ship signed manifests"
        )
    })?;
    let sig_bytes = fetch_bounded_bytes(&agent, &sig_url, "application/octet-stream", MAX_SIG_BYTES)?;
    let manifest = verify_manifest_bytes(&manifest_bytes, &sig_bytes, &tag)?;
    let latest_ver = SemVer::parse(&manifest.version)?;

    if latest_ver < current_ver && !opts.allow_downgrade {
        return Err(format!(
            "refusing rollback from v{current_ver} to older signed release v{latest_ver} (pass --allow-downgrade to override)"
        ));
    }

    let update_available = latest_ver > current_ver || (opts.allow_downgrade && latest_ver != current_ver);
    if !update_available {
        return Ok(UpdateOutcome {
            current_version: current_ver.to_string(),
            latest_version: latest_ver.to_string(),
            tag,
            update_available: false,
            applied: false,
            install_kind: install_kind.as_str().to_string(),
            downloaded_deb: None,
            message: format!("minuki v{current_ver} is already up to date."),
        });
    }

    if opts.check_only {
        let msg = match install_kind {
            InstallKind::SystemPackageDeb => format!(
                "Minuki v{latest_ver} is available (installed: v{current_ver}, .deb). Run `minuki update` to download & verify the signed .deb."
            ),
            _ => format!(
                "Minuki v{latest_ver} is available (installed: v{current_ver}). Run `minuki update` to upgrade."
            ),
        };
        if opts.notify {
            send_desktop_notification("Minuki update available", &msg);
        }
        return Ok(UpdateOutcome {
            current_version: current_ver.to_string(),
            latest_version: latest_ver.to_string(),
            tag,
            update_available: true,
            applied: false,
            install_kind: install_kind.as_str().to_string(),
            downloaded_deb: None,
            message: msg,
        });
    }

    // System-managed Ubuntu `.deb` install: verify & download the signed `.deb` into ~/.cache/minuki
    // rather than mutating root-owned `/usr/bin` directly.
    if install_kind == InstallKind::SystemPackageDeb {
        let deb_name = format!("minuki_{latest_ver}_amd64.deb");
        let deb_asset = manifest
            .assets
            .iter()
            .find(|a| a.name == deb_name)
            .ok_or_else(|| format!("signed manifest for {tag} does not include {deb_name}"))?;
        let cache_dir = user_cache_dir()?.join("minuki");
        fs::create_dir_all(&cache_dir)
            .map_err(|e| format!("failed creating cache dir {}: {e}", cache_dir.display()))?;
        let dest = cache_dir.join(&deb_name);
        refuse_symlink_target(&dest)?;
        let deb_url = format!("{base_dl}/{deb_name}");
        download_and_verify_asset(&agent, &deb_url, deb_asset, &dest)?;
        let msg = format!(
            "Verified signed {deb_name} (Ed25519 + SHA-256). Install with:\n  sudo apt install {}",
            dest.display()
        );
        if opts.notify {
            send_desktop_notification(
                "Minuki .deb update verified",
                &format!("v{latest_ver} verified at {}. Run sudo apt install to upgrade.", dest.display()),
            );
        }
        return Ok(UpdateOutcome {
            current_version: current_ver.to_string(),
            latest_version: latest_ver.to_string(),
            tag,
            update_available: true,
            applied: false,
            install_kind: install_kind.as_str().to_string(),
            downloaded_deb: Some(dest.display().to_string()),
            message: msg,
        });
    }

    if install_kind == InstallKind::ReadOnlySystem {
        return Err(format!(
            "install directory {} is not writable by the current user; upgrade via your system package manager or install to ~/.local/bin",
            install_dir.display()
        ));
    }

    let (cli_asset_name, guard_asset_name) = platform_asset_names()?;
    let cli_asset = manifest
        .assets
        .iter()
        .find(|a| a.name == cli_asset_name)
        .ok_or_else(|| format!("manifest missing asset '{cli_asset_name}'"))?;

    let cli_target = install_dir.join(cli_binary_name());
    let guard_target = install_dir.join(guard_binary_name());
    let has_guard = guard_target.exists()
        && manifest.assets.iter().any(|a| a.name == guard_asset_name);
    refuse_symlink_target(&cli_target)?;
    if has_guard {
        refuse_symlink_target(&guard_target)?;
    }

    let staging = create_private_staging_dir(&install_dir)?;
    let apply_res = (|| -> Result<(), String> {
        let staged_cli = staging.join(cli_binary_name());
        download_and_verify_asset(
            &agent,
            &format!("{base_dl}/{cli_asset_name}"),
            cli_asset,
            &staged_cli,
        )?;
        set_executable_mode(&staged_cli)?;
        smoke_test_staged_minuki(&staged_cli, &manifest.version)?;

        let staged_guard = if has_guard {
            let guard_asset = manifest
                .assets
                .iter()
                .find(|a| a.name == guard_asset_name)
                .ok_or_else(|| format!("manifest missing asset '{guard_asset_name}'"))?;
            let path = staging.join(guard_binary_name());
            download_and_verify_asset(
                &agent,
                &format!("{base_dl}/{guard_asset_name}"),
                guard_asset,
                &path,
            )?;
            set_executable_mode(&path)?;
            Some(path)
        } else {
            None
        };

        atomic_swap_binaries(&cli_target, &staged_cli, has_guard.then_some(&guard_target), staged_guard.as_deref())?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&staging);
    apply_res?;

    restart_guard_if_running(&guard_target);

    let msg = format!(
        "Updated Minuki from v{current_ver} to v{latest_ver} (Ed25519 + SHA-256 verified)."
    );
    if opts.notify {
        send_desktop_notification("Minuki updated", &msg);
    }

    Ok(UpdateOutcome {
        current_version: current_ver.to_string(),
        latest_version: latest_ver.to_string(),
        tag,
        update_available: true,
        applied: true,
        install_kind: install_kind.as_str().to_string(),
        downloaded_deb: None,
        message: msg,
    })
}

fn atomic_swap_binaries(
    cli_target: &Path,
    staged_cli: &Path,
    guard_target: Option<&Path>,
    staged_guard: Option<&Path>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        let cli_backup = cli_target.with_file_name(format!(".{}.prev", cli_binary_name()));
        let had_cli = cli_target.exists();
        if had_cli {
            let _ = fs::remove_file(&cli_backup);
            fs::hard_link(cli_target, &cli_backup)
                .or_else(|_| fs::copy(cli_target, &cli_backup).map(|_| ()))
                .map_err(|e| format!("failed creating rollback backup: {e}"))?;
        }
        if let Err(e) = fs::rename(staged_cli, cli_target) {
            let _ = fs::remove_file(&cli_backup);
            return Err(format!("failed swapping {}: {e}", cli_target.display()));
        }
        if let (Some(gt), Some(sg)) = (guard_target, staged_guard)
            && let Err(e) = fs::rename(sg, gt)
        {
            if had_cli {
                let _ = fs::rename(&cli_backup, cli_target);
            }
            return Err(format!(
                "failed swapping {} (rolled back minuki): {e}",
                gt.display()
            ));
        }
        let _ = fs::remove_file(&cli_backup);
        Ok(())
    }
    #[cfg(windows)]
    {
        // Stop running minuki-guard.exe before replacing it (Windows locks running .exe files).
        if guard_target.is_some() {
            let _ = Command::new("taskkill.exe")
                .args(["/IM", "minuki-guard.exe", "/F"])
                .output();
        }
        let cli_old = cli_target.with_file_name("minuki.exe.old");
        let _ = fs::remove_file(&cli_old);
        if cli_target.exists() {
            fs::rename(cli_target, &cli_old)
                .map_err(|e| format!("failed moving running minuki.exe aside: {e}"))?;
        }
        if let Err(e) = fs::rename(staged_cli, cli_target) {
            let _ = fs::rename(&cli_old, cli_target);
            return Err(format!("failed placing new minuki.exe: {e}"));
        }
        if let (Some(gt), Some(sg)) = (guard_target, staged_guard) {
            let guard_old = gt.with_file_name("minuki-guard.exe.old");
            let _ = fs::remove_file(&guard_old);
            if gt.exists() {
                let _ = fs::rename(gt, &guard_old);
            }
            if let Err(e) = fs::rename(sg, gt) {
                let _ = fs::rename(&guard_old, gt);
                let _ = fs::remove_file(cli_target);
                let _ = fs::rename(&cli_old, cli_target);
                return Err(format!("failed placing new minuki-guard.exe (rolled back): {e}"));
            }
        }
        Ok(())
    }
}

fn restart_guard_if_running(guard_target: &Path) {
    #[cfg(target_os = "linux")]
    {
        let _ = guard_target;
        let _ = Command::new("systemctl")
            .args(["--user", "try-restart", "minuki-guard.service"])
            .output();
    }
    #[cfg(windows)]
    {
        if guard_target.exists() {
            let _ = Command::new(guard_target).arg("run").spawn();
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = guard_target;
    }
}

fn send_desktop_notification(title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("notify-send")
            .args(["--app-name=Minuki", "--urgency=normal", title, body])
            .output();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (title, body);
    }
}

/// Generate a hardened `systemd --user` service unit for `minuki update`.
/// Notice: completely separate from `minuki-guard.service` (`PrivateNetwork=yes`), and has zero
/// clipboard / display access.
#[cfg(any(target_os = "linux", test))]
pub fn render_systemd_update_service(bin: &str, mode: UpdaterMode) -> String {
    let (args, write_clause) = match mode {
        UpdaterMode::Check => (
            "update --check --notify",
            "ReadOnlyPaths=-%h/.local/bin",
        ),
        UpdaterMode::Apply => (
            "update --notify",
            "ReadWritePaths=-%h/.local/bin -%h/.cache/minuki",
        ),
    };
    format!(
        r#"[Unit]
Description=Minuki Signed Release Update Check (sandboxed)
After=network-online.target

[Service]
Type=oneshot
ExecStart={bin} {args}
UnsetEnvironment=DISPLAY WAYLAND_DISPLAY XAUTHORITY
NoNewPrivileges=yes
ProtectSystem=strict
{write_clause}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
"#
    )
}

#[cfg(any(target_os = "linux", test))]
pub fn render_systemd_update_timer() -> &'static str {
    r#"[Unit]
Description=Weekly Minuki Release Update Check

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
"#
}

/// Install the sandboxed weekly updater timer (Linux `systemd --user` or Windows Scheduled Task).
pub fn install_updater(mode: UpdaterMode, bin: &str, dry_run: bool) -> Result<String, String> {
    crate::hooks::validate_minuki_bin(bin)?;

    #[cfg(target_os = "linux")]
    {
        let unit_dir = systemd_user_dir()?;
        let service_path = unit_dir.join("minuki-update.service");
        let timer_path = unit_dir.join("minuki-update.timer");
        let service = render_systemd_update_service(bin, mode);
        let timer = render_systemd_update_timer();

        if dry_run {
            return Ok(format!(
                "[dry-run] would write {} and {} (mode: {:?}) and enable minuki-update.timer",
                service_path.display(),
                timer_path.display(),
                mode
            ));
        }

        fs::create_dir_all(&unit_dir)
            .map_err(|e| format!("failed creating {}: {e}", unit_dir.display()))?;
        fs::write(&service_path, service)
            .map_err(|e| format!("failed writing {}: {e}", service_path.display()))?;
        fs::write(&timer_path, timer)
            .map_err(|e| format!("failed writing {}: {e}", timer_path.display()))?;

        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let _ = Command::new("systemctl")
            .args(["--user", "enable", "--now", "minuki-update.timer"])
            .output();

        Ok(format!(
            "Installed sandboxed weekly updater ({:?}) at {} and enabled minuki-update.timer.",
            mode,
            timer_path.display()
        ))
    }

    #[cfg(windows)]
    {
        let task_cmd = match mode {
            UpdaterMode::Check => format!("\"{bin}\" update --check --notify"),
            UpdaterMode::Apply => format!("\"{bin}\" update --notify"),
        };
        if dry_run {
            return Ok(format!(
                "[dry-run] would register Windows user Scheduled Task 'MinukiUpdateCheck' -> {task_cmd}"
            ));
        }
        let out = Command::new("schtasks.exe")
            .args([
                "/Create",
                "/SC",
                "WEEKLY",
                "/TN",
                "MinukiUpdateCheck",
                "/TR",
                &task_cmd,
                "/F",
            ])
            .output()
            .map_err(|e| format!("failed invoking schtasks.exe: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "schtasks.exe failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(format!(
            "Installed weekly Windows user Scheduled Task 'MinukiUpdateCheck' ({:?}).",
            mode
        ))
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (mode, dry_run);
        Err("install-updater is supported on Linux (systemd --user) and Windows (Task Scheduler)".to_string())
    }
}

pub fn uninstall_updater(dry_run: bool) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        let unit_dir = systemd_user_dir()?;
        let service_path = unit_dir.join("minuki-update.service");
        let timer_path = unit_dir.join("minuki-update.timer");
        if dry_run {
            return Ok(format!(
                "[dry-run] would disable minuki-update.timer and remove {} and {}",
                service_path.display(),
                timer_path.display()
            ));
        }
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "minuki-update.timer"])
            .output();
        let _ = fs::remove_file(&timer_path);
        let _ = fs::remove_file(&service_path);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        Ok("Removed Minuki weekly updater timer and service.".to_string())
    }

    #[cfg(windows)]
    {
        if dry_run {
            return Ok("[dry-run] would delete Scheduled Task 'MinukiUpdateCheck'".to_string());
        }
        let _ = Command::new("schtasks.exe")
            .args(["/Delete", "/TN", "MinukiUpdateCheck", "/F"])
            .output();
        Ok("Removed Windows Scheduled Task 'MinukiUpdateCheck'.".to_string())
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = dry_run;
        Err("uninstall-updater is supported on Linux and Windows".to_string())
    }
}

#[cfg(target_os = "linux")]
fn systemd_user_dir() -> Result<PathBuf, String> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join("systemd").join("user"));
    }
    let home = env::var("HOME").map_err(|_| "HOME environment variable not set".to_string())?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user"))
}

fn user_cache_dir() -> Result<PathBuf, String> {
    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg));
    }
    let home = env::var("HOME")
        .or_else(|_| env::var("LOCALAPPDATA"))
        .map_err(|_| "could not resolve user cache directory".to_string())?;
    Ok(PathBuf::from(home).join(".cache"))
}

fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut f = File::open(path)
        .map_err(|e| format!("failed opening {} for hashing: {e}", path.display()))?;
    let mut hasher = Sha256Context::new(&SHA256);
    let mut total: u64 = 0;
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((hex_lower(hasher.finish().as_ref()), total))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed_b64() -> String {
        BASE64.encode([0x42u8; 32])
    }

    #[test]
    fn sign_and_verify_manifest_roundtrip_and_tamper_rejection() {
        let dir = env::temp_dir().join(format!("minuki-update-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("minuki-linux-x86_64"), b"ELF-fake-minuki-binary").unwrap();
        fs::write(
            dir.join("minuki-guard-linux-x86_64"),
            b"ELF-fake-guard-binary",
        )
        .unwrap();
        fs::write(dir.join("minuki-linux-x86_64.sha256"), b"ignored").unwrap();

        let (mpath, spath, pub_b64) =
            sign_release_manifest("v0.4.0", &dir, &test_seed_b64(), "test-key").unwrap();
        let mbytes = fs::read(&mpath).unwrap();
        let sbytes = fs::read(&spath).unwrap();

        // Valid verification succeeds
        let verified = verify_manifest_with_pubkeys(
            &mbytes,
            &sbytes,
            "v0.4.0",
            &[("test-key", pub_b64.as_str())],
        )
        .expect("valid manifest must verify");
        assert_eq!(verified.version, "0.4.0");
        assert_eq!(verified.assets.len(), 2);

        // T1: Tampering a single byte of the manifest fails Ed25519 verification
        let mut tampered = mbytes.clone();
        tampered[10] ^= 0x01;
        assert!(
            verify_manifest_with_pubkeys(
                &tampered,
                &sbytes,
                "v0.4.0",
                &[("test-key", pub_b64.as_str())]
            )
            .is_err()
        );

        // T1b: Wrong public key is rejected
        let wrong_pk = BASE64.encode([0x99u8; 32]);
        assert!(
            verify_manifest_with_pubkeys(
                &mbytes,
                &sbytes,
                "v0.4.0",
                &[("test-key", wrong_pk.as_str())]
            )
            .is_err()
        );

        // T2/T3: Cross-tag swap attack (serving signed v0.4.0 manifest when v0.5.0 requested) rejected
        assert!(
            verify_manifest_with_pubkeys(
                &mbytes,
                &sbytes,
                "v0.5.0",
                &[("test-key", pub_b64.as_str())]
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redteam_updater_url_allowlist_blocks_ssrf_http_and_evil_hosts() {
        // Allowed GitHub HTTPS hosts
        assert!(validate_updater_url("https://api.github.com/repos/tirion-tools/minuki/releases/latest").is_ok());
        assert!(validate_updater_url("https://github.com/tirion-tools/minuki/releases/download/v0.4.0/minuki-linux-x86_64").is_ok());
        assert!(validate_updater_url("https://objects.githubusercontent.com/github-production-release-asset/123").is_ok());
        assert!(validate_updater_url("https://release-assets.githubusercontent.com/foo").is_ok());

        // Blocked: HTTP downgrade, attacker hosts, subdomain tricks, userinfo, non-443 ports, SSRF
        for bad in [
            "http://github.com/tirion-tools/minuki",
            "https://evil.example/minuki-linux-x86_64",
            "https://github.com.evil.example/x",
            "https://user:pass@github.com/tirion-tools/minuki",
            "https://github.com:8443/tirion-tools/minuki",
            "https://127.0.0.1/releases",
            "https://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_updater_url(bad).is_err(),
                "must reject unsafe updater URL: {bad}"
            );
        }
    }

    #[test]
    fn redteam_semver_anti_rollback_and_systemd_sandboxing() {
        assert!(SemVer::parse("v0.4.0").unwrap() > SemVer::parse("0.3.0").unwrap());
        assert!(SemVer::parse("0.3.0").unwrap() < SemVer::parse("0.4.0").unwrap());
        assert!(SemVer::parse("0.4.0-evil").is_err());
        assert!(SemVer::parse("0.4").is_err());

        // Check-mode systemd unit must keep ~/.local/bin read-only and strip display sockets
        let check_unit = render_systemd_update_service("/usr/bin/minuki", UpdaterMode::Check);
        assert!(check_unit.contains("ProtectSystem=strict"));
        assert!(check_unit.contains("ReadOnlyPaths=-%h/.local/bin"));
        assert!(check_unit.contains("UnsetEnvironment=DISPLAY WAYLAND_DISPLAY XAUTHORITY"));
        assert!(check_unit.contains("NoNewPrivileges=yes"));
        assert!(check_unit.contains("MemoryDenyWriteExecute=yes"));
        assert!(check_unit.contains("update --check --notify"));

        // Apply-mode unit restricts writes strictly to ~/.local/bin and ~/.cache/minuki
        let apply_unit = render_systemd_update_service("/home/u/.local/bin/minuki", UpdaterMode::Apply);
        assert!(apply_unit.contains("ReadWritePaths=-%h/.local/bin -%h/.cache/minuki"));
        assert!(apply_unit.contains("UnsetEnvironment=DISPLAY WAYLAND_DISPLAY XAUTHORITY"));

        let timer_unit = render_systemd_update_timer();
        assert!(timer_unit.contains("OnCalendar=weekly"));
        assert!(timer_unit.contains("RandomizedDelaySec=6h"));
        assert!(timer_unit.contains("Persistent=true"));
    }

    #[test]
    fn embedded_primary_pubkey_decodes_to_32_bytes() {
        for (id, pk_b64) in RELEASE_PUBKEYS_B64 {
            let raw = BASE64.decode(pk_b64).expect("embedded pubkey must decode");
            assert_eq!(raw.len(), 32, "embedded pubkey {id} must be 32 bytes");
        }
    }

    #[test]
    fn hardened_agent_installs_rustls_ring_crypto_provider() {
        let _agent = build_hardened_agent();
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_some(),
            "rustls default CryptoProvider must be installed before HTTPS calls"
        );
    }

    #[test]
    fn parse_latest_release_redirect_tag_extracts_canonical_tag_and_rejects_spoofs() {
        let base = Url::parse("https://github.com/tirion-tools/minuki/releases/latest").unwrap();
        assert_eq!(
            parse_latest_release_redirect_tag(
                &base,
                "https://github.com/tirion-tools/minuki/releases/tag/v0.4.2",
                "tirion-tools",
                "minuki"
            )
            .unwrap(),
            "v0.4.2"
        );
        // Reject off-host, HTTP downgrade, wrong repo, or non-SemVer redirects
        for bad in [
            "http://github.com/tirion-tools/minuki/releases/tag/v0.4.2",
            "https://evil.example/tirion-tools/minuki/releases/tag/v0.4.2",
            "https://github.com/other/repo/releases/tag/v0.4.2",
            "https://github.com/tirion-tools/minuki/releases/tag/v0.4.2/extra",
            "https://github.com/tirion-tools/minuki/releases",
        ] {
            assert!(
                parse_latest_release_redirect_tag(&base, bad, "tirion-tools", "minuki").is_err(),
                "must reject spoofed redirect: {bad}"
            );
        }
    }

    #[test]
    fn redteam_manifest_rejects_path_traversal_and_atomic_swap_rolls_back_on_error() {
        // 1. Even a validly-signed manifest with path traversal in asset name must be rejected
        let seed = BASE64.decode(test_seed_b64()).unwrap();
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_b64 = BASE64.encode(kp.public_key().as_ref());
        let evil_manifest = ReleaseManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            version: "0.4.0".to_string(),
            tag: "v0.4.0".to_string(),
            published_at: "1797759217".to_string(),
            assets: vec![ManifestAsset {
                name: "../evil".to_string(),
                sha256: "a".repeat(64),
                size: 100,
            }],
        };
        let mbytes = serde_json::to_vec(&evil_manifest).unwrap();
        let sig = kp.sign(&domain_separated_payload(&mbytes));
        let sbytes = serde_json::to_vec(&ManifestSignature {
            key_id: "test-key".to_string(),
            algorithm: "ed25519".to_string(),
            signature_b64: BASE64.encode(sig.as_ref()),
        })
        .unwrap();
        assert!(
            verify_manifest_with_pubkeys(
                &mbytes,
                &sbytes,
                "v0.4.0",
                &[("test-key", pub_b64.as_str())]
            )
            .is_err()
        );

        // 2. Atomic swap rollback restores original minuki if minuki-guard swap fails
        let dir = env::temp_dir().join(format!("minuki-swap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cli_target = dir.join(cli_binary_name());
        let guard_target = dir.join(guard_binary_name());
        let staged_cli = dir.join("staged-cli");
        let missing_guard = dir.join("does-not-exist-guard");
        fs::write(&cli_target, b"OLD_CLI_V03").unwrap();
        fs::write(&guard_target, b"OLD_GUARD_V03").unwrap();
        fs::write(&staged_cli, b"NEW_CLI_V04").unwrap();

        let res = atomic_swap_binaries(
            &cli_target,
            &staged_cli,
            Some(&guard_target),
            Some(&missing_guard),
        );
        assert!(res.is_err(), "swap with missing staged guard must fail");
        assert_eq!(
            fs::read(&cli_target).unwrap(),
            b"OLD_CLI_V03",
            "minuki must roll back to original bytes when guard swap fails"
        );

        // 3. Symlink target refusal on Unix
        #[cfg(unix)]
        {
            let link = dir.join("symlink-bin");
            std::os::unix::fs::symlink(&cli_target, &link).unwrap();
            assert!(refuse_symlink_target(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

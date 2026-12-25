//! Signed consumer advisory feed (`minuki-advisories-v1.json` + Ed25519 `.sig`) and
//! pre-emptive zero-day posture matcher for local PCs, phones, routers, cameras, and IoT.
//!
//! Pure Rust (`#![forbid(unsafe_code)]`), zero network calls, zero device telemetry.

use std::io::Read;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey, ed25519::signature::Signer};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use version_compare::{Cmp, compare};

/// Domain-separation prefix for Ed25519 signatures over `minuki-advisories-v1.json`.
pub const ADVISORY_SIGNATURE_DOMAIN: &[u8] = b"tirion-advisories-v1\n";
/// Hard cap on decompressed advisory JSON size (4 MiB).
pub const MAX_ADVISORY_BYTES: usize = 4 * 1024 * 1024;

/// How urgently a non-technical user should act on a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryUrgency {
    Info,
    Recommended,
    Urgent,
}

/// Software installed on the local computer (browser, archive tool, media player, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSoftware {
    pub name: String,
    pub version: String,
}

/// Service banner observed locally on the gateway router or home LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedService {
    pub port: u16,
    pub protocol: String,
    /// Canonical lowercase product name: `"dropbear"`, `"openssh"`, `"dnsmasq"`,
    /// `"miniupnpd"`, `"boa"`, `"goahead"`, `"rompager"`, `"telnet"`, `"rtsp"`, `"http"`.
    pub product: String,
    pub version: Option<String>,
    pub raw_banner: String,
    #[serde(default)]
    pub unauthenticated: bool,
}

/// Read-only UPnP IGD port mapping discovered on the home router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpnpPortForward {
    pub external_port: u16,
    pub internal_port: u16,
    pub protocol: String,
    pub internal_client: String,
    pub description: String,
}

/// Local device fingerprint produced by `minuki-radar` (stays 100% on the user's machine).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFingerprint {
    pub id: String,
    pub label: String,
    pub ip: Option<String>,
    pub mac_vendor: Option<String>,
    pub is_gateway: bool,
    pub is_local_host: bool,
    pub os_family: Option<String>,
    pub os_version: Option<String>,
    pub model: Option<String>,
    #[serde(default)]
    pub installed_apps: Vec<InstalledSoftware>,
    #[serde(default)]
    pub services: Vec<ObservedService>,
    #[serde(default)]
    pub upnp_forwarded_ports: Vec<UpnpPortForward>,
}

/// Rule specifying which local device or service an advisory applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdvisoryMatch {
    /// Matches a locally observed network service banner (e.g., `dropbear` `< 2026.95`,
    /// `openssh` `< 9.8`, `dnsmasq` `< 2.83`, or any version of `boa` when `affected_below` is `None`).
    ServiceBanner {
        product: String,
        #[serde(default)]
        affected_below: Option<String>,
    },
    /// Matches an OS family (`ios`, `ipados`, `macos`, `windows`, `ubuntu`, `openwrt`, `synology`)
    /// running below `affected_below`.
    OsVersion {
        os_family: String,
        affected_below: String,
    },
    /// Matches an installed consumer app/browser (`chrome`, `edge`, `firefox`, `brave`, `7zip`, `vlc`)
    /// running below `affected_below`.
    AppVersion {
        app: String,
        affected_below: String,
    },
    /// Matches a router / NAS / camera / baby monitor vendor + model substring.
    DeviceModel {
        vendor_contains: String,
        #[serde(default)]
        model_contains: Option<String>,
        #[serde(default)]
        affected_firmware_below: Option<String>,
    },
}

/// One plain-English consumer advisory entry inside `minuki-advisories-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryEntry {
    pub id: String,
    #[serde(default)]
    pub cve: Option<String>,
    pub urgency: AdvisoryUrgency,
    #[serde(default)]
    pub actively_exploited: bool,
    pub matcher: AdvisoryMatch,
    pub title: String,
    pub plain_summary: String,
    pub steps: Vec<String>,
    #[serde(default)]
    pub unpatchable_workaround: Option<String>,
    #[serde(default)]
    pub source_url: Option<String>,
}

/// Signed static consumer advisory feed (`minuki-advisories-v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryFeed {
    pub schema_version: u32,
    pub created_unix: u64,
    pub advisories: Vec<AdvisoryEntry>,
}

/// Errors returned while verifying or parsing an [`AdvisoryFeed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryError {
    InvalidPublicKey,
    InvalidSignature,
    DecompressionFailed,
    TooLarge,
    InvalidJson(String),
    UnsupportedSchema(u32),
    RollbackDetected {
        found_unix: u64,
        min_required_unix: u64,
    },
}

impl std::fmt::Display for AdvisoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid Ed25519 verifying key"),
            Self::InvalidSignature => write!(f, "advisory feed Ed25519 signature invalid"),
            Self::DecompressionFailed => write!(f, "advisory feed gzip decompression failed"),
            Self::TooLarge => write!(f, "advisory feed exceeds size limit"),
            Self::InvalidJson(e) => write!(f, "invalid advisory feed JSON: {e}"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported advisory schema_version {v}"),
            Self::RollbackDetected {
                found_unix,
                min_required_unix,
            } => write!(
                f,
                "advisory feed rollback rejected ({found_unix} < {min_required_unix})"
            ),
        }
    }
}

impl std::error::Error for AdvisoryError {}

impl AdvisoryFeed {
    /// Strictly verify RFC 8032 Ed25519 signature over `ADVISORY_SIGNATURE_DOMAIN || raw_json`,
    /// enforce monotonic `created_unix >= min_created_unix`, and parse the feed.
    pub fn verify_and_load(
        raw_or_gzip: &[u8],
        signature_64: &[u8; 64],
        pubkey_32: &[u8; 32],
        min_created_unix: u64,
    ) -> Result<Self, AdvisoryError> {
        let raw = maybe_gunzip(raw_or_gzip)?;
        verify_advisory_signature(&raw, signature_64, pubkey_32)?;
        let feed = Self::parse_raw(&raw)?;
        if feed.created_unix < min_created_unix {
            return Err(AdvisoryError::RollbackDetected {
                found_unix: feed.created_unix,
                min_required_unix: min_created_unix,
            });
        }
        Ok(feed)
    }

    /// Parse a local trusted/test advisory JSON buffer without checking a signature.
    pub fn load_unsigned(raw_or_gzip: &[u8]) -> Result<Self, AdvisoryError> {
        let raw = maybe_gunzip(raw_or_gzip)?;
        Self::parse_raw(&raw)
    }

    fn parse_raw(raw: &[u8]) -> Result<Self, AdvisoryError> {
        let feed: Self =
            serde_json::from_slice(raw).map_err(|e| AdvisoryError::InvalidJson(e.to_string()))?;
        if feed.schema_version != 1 {
            return Err(AdvisoryError::UnsupportedSchema(feed.schema_version));
        }
        Ok(feed)
    }
}

/// Sign raw advisory JSON bytes with domain separation (`ADVISORY_SIGNATURE_DOMAIN || raw`).
pub fn sign_advisory_raw(raw: &[u8], signing_key: &SigningKey) -> [u8; 64] {
    let mut msg = Vec::with_capacity(ADVISORY_SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(ADVISORY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(raw);
    signing_key.sign(&msg).to_bytes()
}

/// Strictly verify an RFC 8032 Ed25519 signature over `ADVISORY_SIGNATURE_DOMAIN || raw`.
pub fn verify_advisory_signature(
    raw: &[u8],
    signature_64: &[u8; 64],
    pubkey_32: &[u8; 32],
) -> Result<(), AdvisoryError> {
    let vk = VerifyingKey::from_bytes(pubkey_32).map_err(|_| AdvisoryError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature_64);
    let mut msg = Vec::with_capacity(ADVISORY_SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(ADVISORY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(raw);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| AdvisoryError::InvalidSignature)
}

/// Actionable plain-English finding generated for one discovered home device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadarFinding {
    pub advisory_id: String,
    pub cve: Option<String>,
    pub urgency: AdvisoryUrgency,
    pub actively_exploited: bool,
    pub device_id: String,
    pub device_label: String,
    pub title: String,
    pub plain_summary: String,
    pub steps: Vec<String>,
    pub unpatchable_workaround: Option<String>,
    pub technical_detail: String,
    pub source_url: Option<String>,
}

/// Match discovered home devices against BOTH pre-emptive zero-day posture rules (zero CVE needed)
/// AND the signed [`AdvisoryFeed`], returning findings sorted highest-urgency first.
pub fn evaluate_devices(devices: &[DeviceFingerprint], feed: &AdvisoryFeed) -> Vec<RadarFinding> {
    let mut out = Vec::new();

    for dev in devices {
        // 1. Pre-emptive zero-day posture checks (catches exposed attack surfaces before CVEs exist)
        evaluate_device_posture(dev, &mut out);

        // 2. Signed advisory feed matching
        for adv in &feed.advisories {
            if let Some(detail) = matches_advisory(dev, &adv.matcher) {
                out.push(RadarFinding {
                    advisory_id: adv.id.clone(),
                    cve: adv.cve.clone(),
                    urgency: adv.urgency,
                    actively_exploited: adv.actively_exploited,
                    device_id: dev.id.clone(),
                    device_label: dev.label.clone(),
                    title: adv.title.clone(),
                    plain_summary: adv.plain_summary.clone(),
                    steps: adv.steps.clone(),
                    unpatchable_workaround: adv.unpatchable_workaround.clone(),
                    technical_detail: detail,
                    source_url: adv.source_url.clone(),
                });
            }
        }
    }

    // Highest urgency & actively-exploited first, stable tie-break by advisory_id.
    out.sort_by(|a, b| {
        b.urgency
            .cmp(&a.urgency)
            .then_with(|| b.actively_exploited.cmp(&a.actively_exploited))
            .then_with(|| a.advisory_id.cmp(&b.advisory_id))
    });
    out
}

/// Pre-emptive zero-day hygiene checks that require NO CVE to protect a home user.
fn evaluate_device_posture(dev: &DeviceFingerprint, out: &mut Vec<RadarFinding>) {
    // P1: Telnet open on any router, camera, or home gadget
    if let Some(svc) = dev
        .services
        .iter()
        .find(|s| s.product.eq_ignore_ascii_case("telnet") || s.port == 23)
    {
        out.push(RadarFinding {
            advisory_id: "MNK-POSTURE-TELNET".to_string(),
            cve: None,
            urgency: AdvisoryUrgency::Urgent,
            actively_exploited: true,
            device_id: dev.id.clone(),
            device_label: dev.label.clone(),
            title: format!("{} has an unsafe old remote-login service (Telnet) turned on", dev.label),
            plain_summary: "Telnet sends passwords without encryption and is one of the top ways automated internet botnets take over home routers and cameras.".to_string(),
            steps: vec![
                "Open the device's settings page and disable Telnet / remote administration.".to_string(),
                "Install the latest firmware update from the manufacturer.".to_string(),
            ],
            unpatchable_workaround: Some(
                "If this gadget has no setting to turn off Telnet, move it to your Guest Wi-Fi network or replace it.".to_string(),
            ),
            technical_detail: format!(
                "ip={} port={} banner={}",
                dev.ip.as_deref().unwrap_or("unknown"),
                svc.port,
                svc.raw_banner
            ),
            source_url: None,
        });
    }

    // P2: SSH open on the home router (pre-empts Dropbear / OpenSSH router zero-days!)
    if dev.is_gateway {
        if let Some(svc) = dev
            .services
            .iter()
            .find(|s| s.port == 22 || s.product == "dropbear" || s.product == "openssh")
        {
            out.push(RadarFinding {
                advisory_id: "MNK-POSTURE-ROUTER-SSH".to_string(),
                cve: None,
                urgency: AdvisoryUrgency::Recommended,
                actively_exploited: false,
                device_id: dev.id.clone(),
                device_label: dev.label.clone(),
                title: format!("{} has remote command-line access (SSH) turned on", dev.label),
                plain_summary: "Most people never need SSH enabled on their home router. Turning it off protects your router from future SSH security bugs automatically.".to_string(),
                steps: vec![
                    format!(
                        "Open your router settings page (usually http://{}) and sign in.",
                        dev.ip.as_deref().unwrap_or("192.168.1.1")
                    ),
                    "Look under Administration / System and turn off SSH access (especially WAN/internet SSH).".to_string(),
                ],
                unpatchable_workaround: None,
                technical_detail: format!(
                    "gateway_ip={} port={} product={} version={} banner={}",
                    dev.ip.as_deref().unwrap_or("unknown"),
                    svc.port,
                    svc.product,
                    svc.version.as_deref().unwrap_or("unknown"),
                    svc.raw_banner
                ),
                source_url: None,
            });
        }
    }

    // P3: Risky UPnP port forwards exposing internal services to the public internet
    const RISKY_PORTS: &[u16] = &[22, 23, 80, 445, 554, 3389, 5900, 8080, 8443];
    for pf in &dev.upnp_forwarded_ports {
        if RISKY_PORTS.contains(&pf.external_port) || RISKY_PORTS.contains(&pf.internal_port) {
            out.push(RadarFinding {
                advisory_id: format!("MNK-POSTURE-UPNP-{}", pf.external_port),
                cve: None,
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: false,
                device_id: dev.id.clone(),
                device_label: dev.label.clone(),
                title: format!(
                    "Your router is exposing port {} to the public internet automatically",
                    pf.external_port
                ),
                plain_summary: format!(
                    "An automatic router rule (UPnP) opened external port {} directly to {} inside your home.",
                    pf.external_port, pf.internal_client
                ),
                steps: vec![
                    format!(
                        "Open your router settings page (http://{}).",
                        dev.ip.as_deref().unwrap_or("192.168.1.1")
                    ),
                    "Turn off UPnP (Universal Plug and Play) unless a specific app requires it, and delete unknown port forwards.".to_string(),
                ],
                unpatchable_workaround: None,
                technical_detail: format!(
                    "upnp_forward={} {}:{} -> {}:{} desc={}",
                    pf.protocol,
                    dev.ip.as_deref().unwrap_or("gateway"),
                    pf.external_port,
                    pf.internal_client,
                    pf.internal_port,
                    pf.description
                ),
                source_url: None,
            });
        }
    }

    // P4: Unauthenticated RTSP camera / baby-monitor video feed on local network
    if let Some(svc) = dev
        .services
        .iter()
        .find(|s| s.product.eq_ignore_ascii_case("rtsp") && s.unauthenticated)
    {
        out.push(RadarFinding {
            advisory_id: "MNK-POSTURE-RTSP-UNAUTH".to_string(),
            cve: None,
            urgency: AdvisoryUrgency::Urgent,
            actively_exploited: false,
            device_id: dev.id.clone(),
            device_label: dev.label.clone(),
            title: format!("{} appears to share a camera stream without a password", dev.label),
            plain_summary: "A video streaming service responded without asking for a password. Anyone on your Wi-Fi (or through a router port forward) could view it.".to_string(),
            steps: vec![
                "Open the camera or baby monitor app and set a strong device password.".to_string(),
                "Turn off RTSP / local streaming if you don't use it, and keep the device on Guest Wi-Fi.".to_string(),
            ],
            unpatchable_workaround: Some(
                "Move the camera or baby monitor to an isolated Guest Wi-Fi network with internet remote viewing disabled.".to_string(),
            ),
            technical_detail: format!(
                "ip={} port={} rtsp_unauth=true banner={}",
                dev.ip.as_deref().unwrap_or("unknown"),
                svc.port,
                svc.raw_banner
            ),
            source_url: None,
        });
    }
}

fn matches_advisory(dev: &DeviceFingerprint, matcher: &AdvisoryMatch) -> Option<String> {
    match matcher {
        AdvisoryMatch::ServiceBanner {
            product,
            affected_below,
        } => {
            for svc in &dev.services {
                if !svc.product.eq_ignore_ascii_case(product) {
                    continue;
                }
                match affected_below {
                    None => {
                        return Some(format!(
                            "ip={} port={} product={} banner={}",
                            dev.ip.as_deref().unwrap_or("local"),
                            svc.port,
                            svc.product,
                            svc.raw_banner
                        ));
                    }
                    Some(fixed) => {
                        if let Some(obs_ver) = &svc.version {
                            if version_is_below(obs_ver, fixed) {
                                return Some(format!(
                                    "ip={} port={} product={} observed={} fixed={}",
                                    dev.ip.as_deref().unwrap_or("local"),
                                    svc.port,
                                    svc.product,
                                    obs_ver,
                                    fixed
                                ));
                            }
                        }
                    }
                }
            }
            None
        }
        AdvisoryMatch::OsVersion {
            os_family,
            affected_below,
        } => {
            let fam = dev.os_family.as_deref()?;
            let ver = dev.os_version.as_deref()?;
            if fam.eq_ignore_ascii_case(os_family) && version_is_below(ver, affected_below) {
                Some(format!(
                    "os_family={fam} observed={ver} fixed={affected_below}"
                ))
            } else {
                None
            }
        }
        AdvisoryMatch::AppVersion {
            app,
            affected_below,
        } => {
            for sw in &dev.installed_apps {
                if sw.name.eq_ignore_ascii_case(app)
                    && version_is_below(&sw.version, affected_below)
                {
                    return Some(format!(
                        "app={} observed={} fixed={}",
                        sw.name, sw.version, affected_below
                    ));
                }
            }
            None
        }
        AdvisoryMatch::DeviceModel {
            vendor_contains,
            model_contains,
            affected_firmware_below,
        } => {
            let vendor_hay = format!(
                "{} {}",
                dev.mac_vendor.as_deref().unwrap_or(""),
                dev.label
            )
            .to_ascii_lowercase();
            if !vendor_hay.contains(&vendor_contains.to_ascii_lowercase()) {
                return None;
            }
            if let Some(m_sub) = model_contains {
                let model_hay = format!(
                    "{} {}",
                    dev.model.as_deref().unwrap_or(""),
                    dev.label
                )
                .to_ascii_lowercase();
                if !model_hay.contains(&m_sub.to_ascii_lowercase()) {
                    return None;
                }
            }
            if let Some(fixed) = affected_firmware_below {
                let obs = dev.os_version.as_deref()?;
                if !version_is_below(obs, fixed) {
                    return None;
                }
                return Some(format!(
                    "vendor={vendor_contains} model={} observed_fw={obs} fixed={fixed}",
                    dev.model.as_deref().unwrap_or("unknown")
                ));
            }
            Some(format!(
                "vendor={vendor_contains} model={}",
                dev.model.as_deref().unwrap_or("unknown")
            ))
        }
    }
}

/// Compare two software version strings cleanly (`2025.88 < 2026.95`, `9.7p1 < 9.8`, `18.3.1 < 18.4`).
pub fn version_is_below(observed: &str, fixed: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .trim_start_matches(['v', 'V'])
            .replace("p", ".")
    };
    matches!(compare(norm(observed), norm(fixed)), Ok(Cmp::Lt))
}

/// Built-in offline baseline consumer advisories (used when offline or merged with the
/// live signed `minuki-advisories-v1.json` feed).
pub fn builtin_baseline_feed() -> AdvisoryFeed {
    AdvisoryFeed {
        schema_version: 1,
        created_unix: 1_798_156_800,
        advisories: vec![
            AdvisoryEntry {
                id: "MNK-ADV-DROPBEAR-001".to_string(),
                cve: Some("CVE-2025-14282".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "dropbear".to_string(),
                    affected_below: Some("2025.89".to_string()),
                },
                title: "Your router or home device is running a vulnerable Dropbear SSH service".to_string(),
                plain_summary: "An older version of Dropbear SSH was detected on your network. Known flaws in older Dropbear releases allow attackers to bypass security protections or compromise embedded routers.".to_string(),
                steps: vec![
                    "Open your router's admin settings page and install the latest firmware update.".to_string(),
                    "Disable SSH access on your router unless you actively need it.".to_string(),
                    "If this is an ISP-provided router you cannot update, reboot it and ask your ISP for a firmware update.".to_string(),
                ],
                unpatchable_workaround: Some(
                    "Turn off remote management and SSH in your router settings so the vulnerable service cannot be reached.".to_string(),
                ),
                source_url: Some("https://matt.ucc.asn.au/dropbear/CHANGES".to_string()),
            },
            AdvisoryEntry {
                id: "MNK-ADV-OPENSSH-001".to_string(),
                cve: Some("CVE-2024-6387".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "openssh".to_string(),
                    affected_below: Some("9.8".to_string()),
                },
                title: "A device on your network is running an outdated OpenSSH server".to_string(),
                plain_summary: "Older OpenSSH servers have critical remote-takeover vulnerabilities (including regreSSHion).".to_string(),
                steps: vec![
                    "Install OS or firmware updates on this device.".to_string(),
                    "Make sure port 22 is not forwarded from your router to the internet.".to_string(),
                ],
                unpatchable_workaround: None,
                source_url: Some("https://www.openssh.com/security.html".to_string()),
            },
            AdvisoryEntry {
                id: "MNK-ADV-DNSMASQ-001".to_string(),
                cve: Some("CVE-2020-25681".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "dnsmasq".to_string(),
                    affected_below: Some("2.83".to_string()),
                },
                title: "Your router's DNS service (dnsmasq) is severely out of date".to_string(),
                plain_summary: "Your router is running an old version of dnsmasq affected by DNSpooq flaws that can redirect web traffic or crash the router.".to_string(),
                steps: vec![
                    "Install the latest firmware update for your router.".to_string(),
                    "If no update exists from the manufacturer, consider replacing the router.".to_string(),
                ],
                unpatchable_workaround: Some(
                    "Enable DNS-over-HTTPS (Secure DNS) inside Chrome, Firefox, or your phone settings so your browser does not rely on the router's DNS.".to_string(),
                ),
                source_url: Some("https://thekelleys.org.uk/dnsmasq/CHANGELOG".to_string()),
            },
            AdvisoryEntry {
                id: "MNK-ADV-BOA-001".to_string(),
                cve: Some("CISA-BOA-EOL".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "boa".to_string(),
                    affected_below: None,
                },
                title: "A router or camera on your Wi-Fi runs an abandoned web server (Boa)".to_string(),
                plain_summary: "Boa has been discontinued since 2005 and is heavily targeted by automated router and camera attacks.".to_string(),
                steps: vec![
                    "Check whether the manufacturer offers a newer firmware update.".to_string(),
                    "Turn off remote viewing / WAN management immediately.".to_string(),
                ],
                unpatchable_workaround: Some(
                    "Move this device to an isolated Guest Wi-Fi network and plan to replace it with a supported model.".to_string(),
                ),
                source_url: Some("https://www.cisa.gov/news-events/alerts".to_string()),
            },
            AdvisoryEntry {
                id: "MNK-ADV-GOAHEAD-001".to_string(),
                cve: Some("CVE-2021-42342".to_string()),
                urgency: AdvisoryUrgency::Urgent,
                actively_exploited: true,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "goahead".to_string(),
                    affected_below: Some("5.1.5".to_string()),
                },
                title: "A camera, baby monitor, or IoT device runs an outdated GoAhead web server".to_string(),
                plain_summary: "Older GoAhead embedded web servers have well-known remote takeover flaws actively abused against IP cameras and home gadgets.".to_string(),
                steps: vec![
                    "Update the device's firmware through its official mobile app.".to_string(),
                    "Disable UPnP and remote internet viewing on your router.".to_string(),
                ],
                unpatchable_workaround: Some(
                    "Keep this device strictly on Guest Wi-Fi without port forwarding.".to_string(),
                ),
                source_url: None,
            },
            AdvisoryEntry {
                id: "MNK-ADV-MINIUPNPD-001".to_string(),
                cve: Some("CVE-2020-12695".to_string()),
                urgency: AdvisoryUrgency::Recommended,
                actively_exploited: false,
                matcher: AdvisoryMatch::ServiceBanner {
                    product: "miniupnpd".to_string(),
                    affected_below: Some("2.1.20200510".to_string()),
                },
                title: "Your router's UPnP service (MiniUPnPd) is out of date".to_string(),
                plain_summary: "Older versions of MiniUPnPd have security bugs (including CallStranger) that can be abused to leak data or open ports.".to_string(),
                steps: vec![
                    "Update your router firmware.".to_string(),
                    "Turn off UPnP in your router settings if you don't specifically need it.".to_string(),
                ],
                unpatchable_workaround: None,
                source_url: None,
            },
        ],
    }
}

fn maybe_gunzip(bytes: &[u8]) -> Result<Vec<u8>, AdvisoryError> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut dec = GzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = (&mut dec).take((MAX_ADVISORY_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(|_| AdvisoryError::DecompressionFailed)?;
        if out.len() > MAX_ADVISORY_BYTES {
            return Err(AdvisoryError::TooLarge);
        }
        Ok(out)
    } else {
        if bytes.len() > MAX_ADVISORY_BYTES {
            return Err(AdvisoryError::TooLarge);
        }
        Ok(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_advisory_feed_roundtrip_and_tamper_rollback_rejection() {
        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let vk = sk.verifying_key().to_bytes();
        let feed = builtin_baseline_feed();
        let raw = serde_json::to_vec(&feed).unwrap();
        let sig = sign_advisory_raw(&raw, &sk);

        let loaded = AdvisoryFeed::verify_and_load(&raw, &sig, &vk, feed.created_unix)
            .expect("valid signed advisory feed");
        assert_eq!(loaded.advisories.len(), feed.advisories.len());

        // Rollback rejected
        assert_eq!(
            AdvisoryFeed::verify_and_load(&raw, &sig, &vk, feed.created_unix + 1).unwrap_err(),
            AdvisoryError::RollbackDetected {
                found_unix: feed.created_unix,
                min_required_unix: feed.created_unix + 1
            }
        );

        // Tampered JSON rejected
        let mut bad = raw.clone();
        bad[0] ^= 0x20;
        assert_eq!(
            AdvisoryFeed::verify_and_load(&bad, &sig, &vk, 0).unwrap_err(),
            AdvisoryError::InvalidSignature
        );
    }

    #[test]
    fn catches_vulnerable_router_dropbear_upnp_and_unauth_baby_monitor() {
        let router = DeviceFingerprint {
            id: "gw-1".into(),
            label: "Your ASUS router (RT-AX86U)".into(),
            ip: Some("192.168.1.1".into()),
            mac_vendor: Some("ASUSTeK".into()),
            is_gateway: true,
            services: vec![ObservedService {
                port: 22,
                protocol: "tcp".into(),
                product: "dropbear".into(),
                version: Some("2025.88".into()),
                raw_banner: "SSH-2.0-dropbear_2025.88".into(),
                unauthenticated: false,
            }],
            upnp_forwarded_ports: vec![UpnpPortForward {
                external_port: 22,
                internal_port: 22,
                protocol: "TCP".into(),
                internal_client: "192.168.1.10".into(),
                description: "ssh".into(),
            }],
            ..Default::default()
        };

        let baby_cam = DeviceFingerprint {
            id: "lan-cam".into(),
            label: "Baby monitor (192.168.1.44)".into(),
            ip: Some("192.168.1.44".into()),
            services: vec![
                ObservedService {
                    port: 80,
                    protocol: "tcp".into(),
                    product: "boa".into(),
                    version: Some("0.94.14rc21".into()),
                    raw_banner: "Server: Boa/0.94.14rc21".into(),
                    unauthenticated: false,
                },
                ObservedService {
                    port: 554,
                    protocol: "tcp".into(),
                    product: "rtsp".into(),
                    version: None,
                    raw_banner: "RTSP/1.0 200 OK".into(),
                    unauthenticated: true,
                },
            ],
            ..Default::default()
        };

        let findings = evaluate_devices(&[router, baby_cam], &builtin_baseline_feed());
        let ids: Vec<&str> = findings.iter().map(|f| f.advisory_id.as_str()).collect();
        assert!(ids.contains(&"MNK-ADV-DROPBEAR-001"), "missing dropbear: {ids:?}");
        assert!(ids.contains(&"MNK-POSTURE-ROUTER-SSH"), "missing router ssh posture: {ids:?}");
        assert!(ids.contains(&"MNK-POSTURE-UPNP-22"), "missing upnp 22: {ids:?}");
        assert!(ids.contains(&"MNK-ADV-BOA-001"), "missing boa: {ids:?}");
        assert!(ids.contains(&"MNK-POSTURE-RTSP-UNAUTH"), "missing rtsp unauth: {ids:?}");
    }

    #[test]
    fn patched_dropbear_and_clean_router_stay_quiet_on_cves() {
        let patched_router = DeviceFingerprint {
            id: "gw-2".into(),
            label: "Your router".into(),
            ip: Some("192.168.1.1".into()),
            is_gateway: true,
            services: vec![ObservedService {
                port: 22,
                protocol: "tcp".into(),
                product: "dropbear".into(),
                version: Some("2026.95".into()),
                raw_banner: "SSH-2.0-dropbear_2026.95".into(),
                unauthenticated: false,
            }],
            ..Default::default()
        };
        let findings = evaluate_devices(&[patched_router], &builtin_baseline_feed());
        assert!(
            !findings.iter().any(|f| f.advisory_id == "MNK-ADV-DROPBEAR-001"),
            "patched dropbear must not trigger CVE"
        );
    }
}

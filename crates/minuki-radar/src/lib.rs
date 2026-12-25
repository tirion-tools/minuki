#![forbid(unsafe_code)]

//! `minuki-radar` — Unprivileged local device discovery, surgical read-only service
//! fingerprinting (Dropbear/OpenSSH/dnsmasq/UPnP/Boa/GoAhead/RTSP/mDNS), and signed
//! offline consumer advisory matching.
//!
//! Zero root/admin required, zero home inventory ever leaves the machine.

pub mod feed;
pub mod fingerprint;
pub mod lan;
pub mod local_host;
pub mod oui;

use std::net::Ipv4Addr;
use std::time::Duration;

use minuki_intel::{AdvisoryFeed, DeviceFingerprint, RadarFinding, evaluate_devices};
use serde::{Deserialize, Serialize};

/// Configuration for a local home-network radar scan.
#[derive(Debug, Clone)]
pub struct RadarScanOptions {
    /// Only fingerprint the local computer and default gateway router (skip other LAN devices).
    pub gateway_only: bool,
    /// Skip mDNS listening (faster in tests or headless environments).
    pub skip_mdns: bool,
    /// Socket connect/read timeout for gentle local fingerprinting.
    pub probe_timeout: Duration,
    /// Maximum ARP neighbors before assuming a public/office/hotel network and pausing LAN probes.
    pub max_home_neighbors: usize,
}

impl Default for RadarScanOptions {
    fn default() -> Self {
        Self {
            gateway_only: false,
            skip_mdns: false,
            probe_timeout: Duration::from_millis(900),
            max_home_neighbors: 64,
        }
    }
}

/// Complete local scan output (stored strictly on the user's own machine).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarReport {
    pub home_network_eligible: bool,
    pub home_network_note: String,
    pub gateway_ip: Option<String>,
    pub devices: Vec<DeviceFingerprint>,
    pub findings: Vec<RadarFinding>,
}

/// Run a complete unprivileged local scan and evaluate all discovered devices against `feed`.
pub fn run_scan(opts: &RadarScanOptions, feed: &AdvisoryFeed) -> RadarReport {
    let mut devices = Vec::new();

    // 1. This machine (OS, kernel, installed browsers & high-risk consumer apps)
    devices.push(local_host::fingerprint_local_host());

    // 2. Discover default gateway + RFC 1918 home-network check
    let net_ctx = lan::discover_network_context(opts.max_home_neighbors);
    let gateway_ip_str = net_ctx.gateway_ip.map(|ip| ip.to_string());

    if !net_ctx.home_network_eligible {
        let findings = evaluate_devices(&devices, feed);
        return RadarReport {
            home_network_eligible: false,
            home_network_note: net_ctx.note,
            gateway_ip: gateway_ip_str,
            devices,
            findings,
        };
    }

    // 3. Passive mDNS discovery (Apple iOS/macOS, HomeKit, printers, Sonos, Chromecasts, _ssh)
    let mdns_map = if opts.skip_mdns {
        std::collections::HashMap::new()
    } else {
        lan::discover_mdns_devices(Duration::from_millis(1600))
    };

    // 4. Default gateway router (UPnP IGD + Dropbear/OpenSSH + Telnet + HTTP + dnsmasq)
    if let Some(gw_ip) = net_ctx.gateway_ip {
        let gw_dev = build_device_fingerprint(
            gw_ip,
            net_ctx.gateway_mac.as_deref(),
            true,
            mdns_map.get(&gw_ip),
            opts.probe_timeout,
        );
        devices.push(gw_dev);
    }

    // 5. Other household LAN devices (from OS ARP cache + passive mDNS, capped at max_home_neighbors)
    if !opts.gateway_only {
        let mut seen: std::collections::HashSet<Ipv4Addr> = std::collections::HashSet::new();
        if let Some(gw) = net_ctx.gateway_ip {
            seen.insert(gw);
        }
        if let Some(local_ip) = net_ctx.local_ip {
            seen.insert(local_ip);
        }

        // Merge ARP neighbors and mDNS-discovered private LAN IPs.
        let mut targets: Vec<(Ipv4Addr, Option<String>)> = Vec::new();
        for n in &net_ctx.neighbors {
            if seen.insert(n.ip) {
                targets.push((n.ip, n.mac.clone()));
            }
        }
        for &ip in mdns_map.keys() {
            if fingerprint::is_private_home_ipv4(ip) && seen.insert(ip) {
                targets.push((ip, None));
            }
        }

        for (ip, mac) in targets.into_iter().take(opts.max_home_neighbors) {
            let dev = build_device_fingerprint(
                ip,
                mac.as_deref(),
                false,
                mdns_map.get(&ip),
                opts.probe_timeout,
            );
            devices.push(dev);
        }
    }

    let findings = evaluate_devices(&devices, feed);
    RadarReport {
        home_network_eligible: true,
        home_network_note: net_ctx.note,
        gateway_ip: gateway_ip_str,
        devices,
        findings,
    }
}

fn build_device_fingerprint(
    ip: Ipv4Addr,
    mac: Option<&str>,
    is_gateway: bool,
    mdns: Option<&lan::MdnsDeviceInfo>,
    timeout: Duration,
) -> DeviceFingerprint {
    let mac_vendor = mac.and_then(oui::lookup_vendor).map(String::from);
    let mut fp = fingerprint::fingerprint_lan_device(ip, is_gateway, timeout);

    if fp.mac_vendor.is_none() {
        fp.mac_vendor = mac_vendor.clone();
    }

    // Enrich with passive mDNS metadata (Apple iPhone/iPad/Mac model, OS version, friendly name)
    if let Some(m) = mdns {
        if fp.model.is_none() {
            fp.model = m.model.clone();
        }
        if fp.os_family.is_none() {
            fp.os_family = m.os_family.clone();
        }
        if fp.os_version.is_none() {
            fp.os_version = m.os_version.clone();
        }
        if !m.friendly_name.is_empty() && !is_gateway {
            fp.label = format!("{} ({ip})", m.friendly_name);
        }
    }

    // Build a friendly plain-English label when we know the vendor or model.
    if fp.label.is_empty() || fp.label == ip.to_string() {
        fp.label = friendly_device_label(
            ip,
            is_gateway,
            fp.mac_vendor.as_deref(),
            fp.model.as_deref(),
        );
    }

    fp
}

fn friendly_device_label(
    ip: Ipv4Addr,
    is_gateway: bool,
    vendor: Option<&str>,
    model: Option<&str>,
) -> String {
    if is_gateway {
        match (vendor, model) {
            (Some(v), Some(m)) => format!("Your {v} router ({m})"),
            (Some(v), None) => format!("Your {v} router ({ip})"),
            (None, Some(m)) => format!("Your router ({m})"),
            (None, None) => format!("Your home router ({ip})"),
        }
    } else {
        match (vendor, model) {
            (Some(v), Some(m)) => format!("{v} {m} ({ip})"),
            (Some(v), None) => format!("{v} device ({ip})"),
            (None, Some(m)) => format!("{m} ({ip})"),
            (None, None) => format!("Home network device ({ip})"),
        }
    }
}

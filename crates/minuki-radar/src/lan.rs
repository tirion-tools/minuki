//! Unprivileged home LAN discovery:
//! - Default gateway & interface via `netdev` (Linux, Windows, macOS)
//! - OS ARP neighbor table (`/proc/net/arp` on Linux, `arp -a` on Windows/macOS)
//! - Passive mDNS/DNS-SD discovery via `mdns-sd` (Apple iOS/macOS models & OS versions,
//!   HomeKit, printers, Sonos, Chromecasts, advertised `_ssh._tcp` & `_http._tcp`)

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};

use crate::fingerprint::is_private_home_ipv4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanNeighbor {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NetworkContext {
    pub home_network_eligible: bool,
    pub note: String,
    pub local_ip: Option<Ipv4Addr>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub gateway_mac: Option<String>,
    pub neighbors: Vec<LanNeighbor>,
}

#[derive(Debug, Clone, Default)]
pub struct MdnsDeviceInfo {
    pub friendly_name: String,
    pub model: Option<String>,
    pub os_family: Option<String>,
    pub os_version: Option<String>,
}

/// Discover the default gateway, local IPv4, and ARP neighbors while enforcing the
/// household private-network guardrail (pauses on public/airport/large corporate Wi-Fi).
pub fn discover_network_context(max_home_neighbors: usize) -> NetworkContext {
    let gw = netdev::get_default_gateway().ok();
    let iface = netdev::get_default_interface().ok();

    let gateway_ip = gw.as_ref().and_then(|g| g.ipv4.first().copied());
    let gateway_mac = gw.as_ref().map(|g| g.mac_addr.address());
    let local_ip = iface
        .as_ref()
        .and_then(|i| i.ipv4.first().map(|n| n.addr()));

    let Some(gw_ip) = gateway_ip else {
        return NetworkContext {
            home_network_eligible: false,
            note: "No IPv4 default gateway detected (offline or IPv6-only).".to_string(),
            local_ip,
            gateway_ip: None,
            gateway_mac,
            neighbors: Vec::new(),
        };
    };

    if !is_private_home_ipv4(gw_ip) {
        return NetworkContext {
            home_network_eligible: false,
            note: format!(
                "Default gateway {gw_ip} is not a private RFC 1918 home router; skipping LAN scan."
            ),
            local_ip,
            gateway_ip: Some(gw_ip),
            gateway_mac,
            neighbors: Vec::new(),
        };
    }

    let neighbors = read_os_arp_neighbors();
    if neighbors.len() > max_home_neighbors {
        return NetworkContext {
            home_network_eligible: false,
            note: format!(
                "Detected {} network neighbors (>{max_home_neighbors}); pausing LAN scan because this looks like a public, hotel, or office network.",
                neighbors.len()
            ),
            local_ip,
            gateway_ip: Some(gw_ip),
            gateway_mac,
            neighbors: Vec::new(),
        };
    }

    NetworkContext {
        home_network_eligible: true,
        note: format!(
            "Home private network detected (gateway {gw_ip}, {} cached neighbor(s)).",
            neighbors.len()
        ),
        local_ip,
        gateway_ip: Some(gw_ip),
        gateway_mac,
        neighbors,
    }
}

/// Read the OS ARP / neighbor cache without sending any network packets.
pub fn read_os_arp_neighbors() -> Vec<LanNeighbor> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
            return parse_proc_net_arp(&text);
        }
        Vec::new()
    }

    #[cfg(not(target_os = "linux"))]
    {
        let Ok(out) = std::process::Command::new("arp").arg("-a").output() else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        parse_arp_a_output(&text)
    }
}

/// Parse Linux `/proc/net/arp` table rows (skipping incomplete `0x0` entries and non-RFC-1918 IPs).
pub fn parse_proc_net_arp(content: &str) -> Vec<LanNeighbor> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_private_home_ipv4(ip) {
            continue;
        }
        // Flags `0x0` = incomplete ARP entry
        if cols[2] == "0x0" {
            continue;
        }
        let mac = cols[3].to_string();
        if mac == "00:00:00:00:00:00" {
            continue;
        }
        out.push(LanNeighbor { ip, mac: Some(mac) });
    }
    out
}

/// Parse Windows / macOS `arp -a` output lines cleanly.
pub fn parse_arp_a_output(content: &str) -> Vec<LanNeighbor> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Interface:") {
            continue;
        }
        let mut ip: Option<Ipv4Addr> = None;
        let mut mac: Option<String> = None;
        for raw_tok in trimmed.split_whitespace() {
            let tok = raw_tok.trim_matches(|c| c == '(' || c == ')');
            if ip.is_none() {
                if let Ok(parsed) = tok.parse::<Ipv4Addr>() {
                    if is_private_home_ipv4(parsed) {
                        ip = Some(parsed);
                    }
                }
            } else if mac.is_none() && looks_like_mac(tok) {
                mac = Some(tok.to_string());
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            if !mac.eq_ignore_ascii_case("ff-ff-ff-ff-ff-ff")
                && !mac.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
            {
                out.push(LanNeighbor { ip, mac: Some(mac) });
            }
        }
    }
    out
}

fn looks_like_mac(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split([':', '-']).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Passively browse common home mDNS/DNS-SD service types for `listen_duration` to identify
/// Apple iPhones/iPads/Macs (with exact model & OS build TXT records), HomeKit, Sonos, printers,
/// Chromecasts, and advertised SSH/HTTP devices.
pub fn discover_mdns_devices(listen_duration: Duration) -> HashMap<Ipv4Addr, MdnsDeviceInfo> {
    let mut devices: HashMap<Ipv4Addr, MdnsDeviceInfo> = HashMap::new();
    let Ok(mdns) = ServiceDaemon::new() else {
        return devices;
    };

    const SERVICES: &[&str] = &[
        "_companion-link._tcp.local.",
        "_airplay._tcp.local.",
        "_hap._tcp.local.",
        "_ipp._tcp.local.",
        "_googlecast._tcp.local.",
        "_sonos._tcp.local.",
        "_ssh._tcp.local.",
        "_http._tcp.local.",
    ];

    let receivers: Vec<_> = SERVICES
        .iter()
        .filter_map(|svc| mdns.browse(svc).ok())
        .collect();

    let deadline = Instant::now() + listen_duration;
    while Instant::now() < deadline {
        for rx in &receivers {
            while let Ok(ev) = rx.try_recv() {
                if let ServiceEvent::ServiceResolved(info) = ev {
                    let v4s: Vec<Ipv4Addr> = info
                        .get_addresses()
                        .iter()
                        .filter_map(|ip| match ip {
                            IpAddr::V4(v4) if is_private_home_ipv4(*v4) => Some(*v4),
                            _ => None,
                        })
                        .collect();
                    if v4s.is_empty() {
                        continue;
                    }

                    let friendly = info
                        .get_fullname()
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();

                    let props = info.get_properties();
                    let model = props
                        .get_property_val_str("model")
                        .or_else(|| props.get_property_val_str("md"))
                        .or_else(|| props.get_property_val_str("ty"))
                        .map(String::from);

                    let os_version = props
                        .get_property_val_str("osvers")
                        .or_else(|| props.get_property_val_str("rpOS"))
                        .map(String::from);

                    let os_family = infer_mdns_os_family(model.as_deref(), info.get_type());

                    for ip in v4s {
                        let entry = devices.entry(ip).or_default();
                        if entry.friendly_name.is_empty() && !friendly.is_empty() {
                            entry.friendly_name = friendly.clone();
                        }
                        if entry.model.is_none() && model.is_some() {
                            entry.model = model.clone();
                        }
                        if entry.os_family.is_none() && os_family.is_some() {
                            entry.os_family = os_family.clone();
                        }
                        if entry.os_version.is_none() && os_version.is_some() {
                            entry.os_version = os_version.clone();
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(60));
    }

    let _ = mdns.shutdown();
    devices
}

fn infer_mdns_os_family(model: Option<&str>, service_type: &str) -> Option<String> {
    if let Some(m) = model {
        let lower = m.to_ascii_lowercase();
        if lower.starts_with("iphone") {
            return Some("ios".to_string());
        }
        if lower.starts_with("ipad") {
            return Some("ipados".to_string());
        }
        if lower.starts_with("mac") || lower.starts_with("imac") {
            return Some("macos".to_string());
        }
        if lower.starts_with("appletv") {
            return Some("tvos".to_string());
        }
    }
    if service_type.contains("_companion-link") {
        return Some("apple".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_net_arp_and_windows_arp_a() {
        let proc_arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         04:d4:c4:11:22:33     *        wlan0
192.168.1.55     0x1         0x0         00:00:00:00:00:00     *        wlan0
8.8.8.8          0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
";
        let rows = parse_proc_net_arp(proc_arp);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(rows[0].mac.as_deref(), Some("04:d4:c4:11:22:33"));

        let win_arp = "\
Interface: 192.168.1.10 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           04-d4-c4-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
";
        let win_rows = parse_arp_a_output(win_arp);
        assert_eq!(win_rows.len(), 1);
        assert_eq!(win_rows[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(win_rows[0].mac.as_deref(), Some("04-d4-c4-11-22-33"));
    }
}

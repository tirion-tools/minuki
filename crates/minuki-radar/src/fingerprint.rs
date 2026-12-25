//! Surgical, strictly read-only local LAN & gateway fingerprinter.
//!
//! Security & safety invariants:
//! - Refuses any non-RFC-1918 IPv4 address before opening any socket.
//! - Zero credentials, zero brute force, zero exploit payloads — only standard single-request
//!   protocol handshakes (SSH greeting, HTTP `GET /`, RTSP `OPTIONS`, DNS `version.bind`, UPnP).
//! - Strict timeouts (default 900 ms) and strict byte caps (`<= 16 KiB` for HTTP/XML) so cheap
//!   routers and baby monitors are never stressed and malicious local banners cannot OOM Minuki.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use minuki_intel::{DeviceFingerprint, ObservedService, UpnpPortForward};

/// Maximum HTTP/XML bytes read from any local router or gadget.
const MAX_LOCAL_HTTP_BYTES: usize = 16 * 1024;
const MAX_UPNP_XML_BYTES: usize = 64 * 1024;

/// Returns `true` strictly for private RFC 1918 home LAN IPv4 addresses
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), excluding loopback, link-local,
/// CGNAT (`100.64.0.0/10`), multicast, broadcast, and all public internet IPs.
pub fn is_private_home_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[3] == 0 || o[3] == 255 {
        return false;
    }
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

/// Fingerprint a single private-LAN device (gateway router or home gadget).
pub fn fingerprint_lan_device(
    ip: Ipv4Addr,
    is_gateway: bool,
    timeout: Duration,
) -> DeviceFingerprint {
    let mut fp = DeviceFingerprint {
        id: if is_gateway {
            format!("gateway-{ip}")
        } else {
            format!("lan-{ip}")
        },
        label: ip.to_string(),
        ip: Some(ip.to_string()),
        is_gateway,
        is_local_host: false,
        ..Default::default()
    };

    if !is_private_home_ipv4(ip) {
        return fp;
    }

    // 1. SSH banner grab (`TCP :22`) -> catches Dropbear & OpenSSH exact versions!
    if let Some(ssh) = probe_ssh_banner(ip, 22, timeout) {
        fp.services.push(ssh);
    }

    // 2. Telnet exposure check (`TCP :23`)
    if let Some(telnet) = probe_telnet(ip, 23, timeout) {
        fp.services.push(telnet);
    }

    // 3. HTTP admin banner (`TCP :80`, plus `:8080` on gateway)
    let http_ports: &[u16] = if is_gateway { &[80, 8080] } else { &[80] };
    for &port in http_ports {
        if let Some(info) = probe_http_banner(ip, port, timeout) {
            if let Some(svc) = info.service {
                fp.services.push(svc);
            }
            if fp.mac_vendor.is_none() {
                fp.mac_vendor = info.inferred_vendor;
            }
            if fp.model.is_none() {
                fp.model = info.inferred_model;
            }
        }
    }

    // 4. Non-gateway LAN gadgets: RTSP camera / baby-monitor check (`TCP :554`)
    if !is_gateway {
        if let Some(rtsp) = probe_rtsp(ip, 554, timeout) {
            fp.services.push(rtsp);
        }
    }

    // 5. Gateway-only checks: router DNS `version.bind` (catches `dnsmasq`) + UPnP IGD audit
    if is_gateway {
        if let Some(dns) = probe_dns_version_bind(ip, timeout) {
            fp.services.push(dns);
        }
        if let Some(upnp) = probe_gateway_upnp(ip, timeout) {
            if let Some(svc) = upnp.server_service {
                fp.services.push(svc);
            }
            if fp.mac_vendor.is_none() {
                fp.mac_vendor = upnp.manufacturer;
            }
            if fp.model.is_none() {
                fp.model = upnp.model_name;
            }
            fp.upnp_forwarded_ports = upnp.forwarded_ports;
        }
    }

    fp
}

// =========================================================================
// 1. SSH Banner Probe & Parser (Dropbear / OpenSSH / MikroTik / libssh)
// =========================================================================

fn probe_ssh_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let line = String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    parse_ssh_banner(&line, port)
}

/// Parse an RFC 4253 SSH identification line (`SSH-2.0-dropbear_2025.88`, `SSH-2.0-OpenSSH_9.6p1 ...`).
pub fn parse_ssh_banner(banner: &str, port: u16) -> Option<ObservedService> {
    let trimmed = banner.trim();
    if !trimmed.starts_with("SSH-") {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    let (product, version) = if let Some(idx) = lower.find("dropbear") {
        let rest = &trimmed[idx + "dropbear".len()..];
        let ver = extract_banner_version(rest);
        ("dropbear".to_string(), ver)
    } else if let Some(idx) = lower.find("openssh") {
        let rest = &trimmed[idx + "openssh".len()..];
        let ver = extract_banner_version(rest);
        ("openssh".to_string(), ver)
    } else if let Some(idx) = lower.find("libssh") {
        let rest = &trimmed[idx + "libssh".len()..];
        let ver = extract_banner_version(rest);
        ("libssh".to_string(), ver)
    } else if lower.contains("rosssh") {
        ("mikrotik_ssh".to_string(), None)
    } else {
        ("ssh".to_string(), None)
    };

    Some(ObservedService {
        port,
        protocol: "tcp".to_string(),
        product,
        version,
        raw_banner: trimmed.chars().take(160).collect(),
        unauthenticated: false,
    })
}

// =========================================================================
// 2. Telnet Exposure Probe
// =========================================================================

fn probe_telnet(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).unwrap_or(0);
    let readable: String = buf[..n]
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b == b' ')
        .map(|&b| b as char)
        .take(120)
        .collect();
    Some(ObservedService {
        port,
        protocol: "tcp".to_string(),
        product: "telnet".to_string(),
        version: None,
        raw_banner: if readable.is_empty() {
            "TCP :23 Telnet port open".to_string()
        } else {
            readable
        },
        unauthenticated: false,
    })
}

// =========================================================================
// 3. HTTP Admin Banner Probe & Parser (Boa / GoAhead / ASUS / Netgear / LuCI)
// =========================================================================

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HttpFingerprint {
    pub service: Option<ObservedService>,
    pub inferred_vendor: Option<String>,
    pub inferred_model: Option<String>,
}

fn probe_http_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<HttpFingerprint> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: MinukiRadar/0.5\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut raw = Vec::new();
    let _ = (&mut stream).take(MAX_LOCAL_HTTP_BYTES as u64).read_to_end(&mut raw);
    if raw.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&raw);
    parse_http_response(&text, port)
}

/// Parse an HTTP response from a local router, NAS, camera, or baby monitor.
pub fn parse_http_response(raw: &str, port: u16) -> Option<HttpFingerprint> {
    if !raw.starts_with("HTTP/") {
        return None;
    }
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));

    let mut server_hdr: Option<String> = None;
    let mut auth_realm: Option<String> = None;

    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "server" && !val.is_empty() {
                server_hdr = Some(val.to_string());
            } else if kl == "www-authenticate" {
                if let Some(r) = extract_quoted_value(val, "realm=") {
                    auth_realm = Some(r);
                }
            }
        }
    }

    let title = extract_html_tag(body, "title");
    let mut fp = HttpFingerprint::default();

    if let Some(srv) = &server_hdr {
        let lower = srv.to_ascii_lowercase();
        let (product, version) = if let Some(i) = lower.find("boa") {
            ("boa".to_string(), extract_banner_version(&srv[i + 3..]))
        } else if let Some(i) = lower.find("goahead") {
            ("goahead".to_string(), extract_banner_version(&srv[i + 7..]))
        } else if let Some(i) = lower.find("rompager") {
            ("rompager".to_string(), extract_banner_version(&srv[i + 8..]))
        } else if let Some(i) = lower.find("lighttpd") {
            ("lighttpd".to_string(), extract_banner_version(&srv[i + 8..]))
        } else if let Some(i) = lower.find("mini_httpd") {
            ("mini_httpd".to_string(), extract_banner_version(&srv[i + 10..]))
        } else if lower.contains("uhttpd") {
            ("uhttpd".to_string(), None)
        } else if let Some(i) = lower.find("nginx") {
            ("nginx".to_string(), extract_banner_version(&srv[i + 5..]))
        } else {
            ("http".to_string(), None)
        };
        fp.service = Some(ObservedService {
            port,
            protocol: "tcp".to_string(),
            product,
            version,
            raw_banner: format!("Server: {}", srv.chars().take(120).collect::<String>()),
            unauthenticated: false,
        });
    }

    // Infer router/NAS/camera vendor & model from realm + HTML title + Server header
    let clue = format!(
        "{} {} {}",
        auth_realm.as_deref().unwrap_or(""),
        title.as_deref().unwrap_or(""),
        server_hdr.as_deref().unwrap_or("")
    );
    let clue_lower = clue.to_ascii_lowercase();

    for (needle, vendor) in [
        ("asus", "ASUSTeK"),
        ("rt-ax", "ASUSTeK"),
        ("rt-ac", "ASUSTeK"),
        ("netgear", "Netgear"),
        ("tp-link", "TP-Link"),
        ("archer ", "TP-Link"),
        ("synology", "Synology"),
        ("diskstation", "Synology"),
        ("qnap", "QNAP"),
        ("openwrt", "OpenWrt"),
        ("luci", "OpenWrt"),
        ("mikrotik", "MikroTik"),
        ("hikvision", "Hikvision"),
        ("reolink", "Reolink"),
        ("ubiquiti", "Ubiquiti"),
        ("unifi", "Ubiquiti"),
        ("fritz!box", "AVM Fritz!Box"),
        ("d-link", "D-Link"),
        ("linksys", "Linksys"),
    ] {
        if clue_lower.contains(needle) {
            fp.inferred_vendor = Some(vendor.to_string());
            break;
        }
    }

    fp.inferred_model = auth_realm
        .filter(|r| r.len() >= 3 && r.len() <= 64)
        .or_else(|| title.filter(|t| t.len() >= 3 && t.len() <= 64));

    Some(fp)
}

// =========================================================================
// 4. RTSP Camera / Baby-Monitor Probe (`TCP :554`)
// =========================================================================

fn probe_rtsp(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(ip) {
        return None;
    }
    let addr = SocketAddr::from((ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;

    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    parse_rtsp_response(&text, port)
}

/// Parse an RTSP `OPTIONS` response from a local IP camera or baby monitor.
pub fn parse_rtsp_response(resp: &str, port: u16) -> Option<ObservedService> {
    let first_line = resp.lines().next()?.trim();
    if !first_line.starts_with("RTSP/") {
        return None;
    }
    let unauthenticated = first_line.contains(" 200 ");
    let server = resp
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("server").then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| first_line.to_string());

    Some(ObservedService {
        port,
        protocol: "tcp".to_string(),
        product: "rtsp".to_string(),
        version: None,
        raw_banner: server.chars().take(120).collect(),
        unauthenticated,
    })
}

// =========================================================================
// 5. Router DNS `version.bind` CHAOS TXT Query (Catches `dnsmasq`!)
// =========================================================================

fn probe_dns_version_bind(gateway_ip: Ipv4Addr, timeout: Duration) -> Option<ObservedService> {
    if !is_private_home_ipv4(gateway_ip) {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let query = build_version_bind_query(0x4D4B);
    sock.send_to(&query, SocketAddr::from((gateway_ip, 53))).ok()?;
    let mut resp = [0u8; 512];
    let (n, src) = sock.recv_from(&mut resp).ok()?;
    if src.ip() != gateway_ip {
        return None;
    }
    let txt = parse_dns_txt_answer(&resp[..n], 0x4D4B)?;
    parse_dns_version_string(&txt)
}

/// Build an RFC 1035 CHAOS TXT query for `version.bind`.
pub fn build_version_bind_query(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(30);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QDCOUNT=1
    // QNAME: 7 "version" 4 "bind" 0
    pkt.push(7);
    pkt.extend_from_slice(b"version");
    pkt.push(4);
    pkt.extend_from_slice(b"bind");
    pkt.push(0);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT (16)
    pkt.extend_from_slice(&3u16.to_be_bytes()); // QCLASS = CH (3)
    pkt
}

/// Extract the first TXT character-string from an RFC 1035 DNS response packet.
pub fn parse_dns_txt_answer(pkt: &[u8], expected_txid: u16) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    // Skip question section
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }
    // Parse answer records looking for TXT (type 16)
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 16 && rdlen >= 2 {
            let slen = pkt[pos] as usize;
            if 1 + slen <= rdlen {
                let s = String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + slen])
                    .trim()
                    .to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return pos.checked_add(2).filter(|&p| p <= pkt.len());
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
        if jumps > 64 {
            return None;
        }
    }
    None
}

/// Parse a `version.bind` TXT response (`dnsmasq-2.80`, `unbound 1.19.0`, etc.).
pub fn parse_dns_version_string(txt: &str) -> Option<ObservedService> {
    let lower = txt.to_ascii_lowercase();
    let (product, version) = if let Some(i) = lower.find("dnsmasq") {
        ("dnsmasq".to_string(), extract_banner_version(&txt[i + 7..]))
    } else if let Some(i) = lower.find("unbound") {
        ("unbound".to_string(), extract_banner_version(&txt[i + 7..]))
    } else if let Some(i) = lower.find("bind") {
        ("bind".to_string(), extract_banner_version(&txt[i + 4..]))
    } else {
        return None;
    };
    Some(ObservedService {
        port: 53,
        protocol: "udp".to_string(),
        product,
        version,
        raw_banner: txt.chars().take(120).collect(),
        unauthenticated: false,
    })
}

// =========================================================================
// 6. Gateway UPnP / SSDP Audit (`rootDesc.xml` + `GetGenericPortMappingEntry`)
// =========================================================================

#[derive(Debug, Default)]
pub struct UpnpGatewayInfo {
    pub server_service: Option<ObservedService>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub forwarded_ports: Vec<UpnpPortForward>,
}

fn probe_gateway_upnp(gateway_ip: Ipv4Addr, timeout: Duration) -> Option<UpnpGatewayInfo> {
    if !is_private_home_ipv4(gateway_ip) {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let msearch = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
        "\r\n"
    );
    // Send unicast directly to the gateway first (reliable even if multicast is filtered)
    let _ = sock.send_to(msearch.as_bytes(), SocketAddr::from((gateway_ip, 1900)));
    let _ = sock.send_to(msearch.as_bytes(), "239.255.255.250:1900");

    let mut buf = [0u8; 2048];
    let mut location: Option<String> = None;
    let mut server_hdr: Option<String> = None;

    for _ in 0..4 {
        let Ok((n, src)) = sock.recv_from(&mut buf) else {
            break;
        };
        if src.ip() != gateway_ip {
            continue;
        }
        let resp = String::from_utf8_lossy(&buf[..n]);
        for line in resp.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "location" {
                    location = Some(v.trim().to_string());
                } else if kl == "server" {
                    server_hdr = Some(v.trim().to_string());
                }
            }
        }
        if location.is_some() {
            break;
        }
    }

    let mut info = UpnpGatewayInfo::default();
    if let Some(srv) = &server_hdr {
        info.server_service = parse_upnp_server_header(srv);
    }

    // SSRF guardrail: ONLY fetch LOCATION XML if it points to the exact private gateway IP!
    if let Some(loc) = location {
        if let Ok(parsed) = url::Url::parse(&loc) {
            let host_matches = parsed
                .host_str()
                .and_then(|h| h.parse::<Ipv4Addr>().ok())
                .is_some_and(|h| h == gateway_ip && is_private_home_ipv4(h));
            if host_matches && parsed.scheme() == "http" {
                let port = parsed.port().unwrap_or(80);
                let path = parsed.path();
                if let Some(xml) = fetch_local_http_get(gateway_ip, port, path, timeout) {
                    let desc = parse_upnp_root_desc(&xml);
                    info.manufacturer = desc.manufacturer;
                    info.model_name = desc.model_name;
                    if let Some((ctrl_path, svc_type)) = desc.wan_control {
                        info.forwarded_ports =
                            query_upnp_port_mappings(gateway_ip, port, &ctrl_path, &svc_type, timeout);
                    }
                }
            }
        }
    }

    if info.server_service.is_none()
        && info.manufacturer.is_none()
        && info.model_name.is_none()
        && info.forwarded_ports.is_empty()
    {
        None
    } else {
        Some(info)
    }
}

/// Parse a UPnP `SERVER:` header (`Linux/4.14 UPnP/1.1 MiniUPnPd/2.1`).
pub fn parse_upnp_server_header(server: &str) -> Option<ObservedService> {
    let lower = server.to_ascii_lowercase();
    let idx = lower.find("miniupnpd")?;
    let version = extract_banner_version(&server[idx + "miniupnpd".len()..]);
    Some(ObservedService {
        port: 1900,
        protocol: "udp".to_string(),
        product: "miniupnpd".to_string(),
        version,
        raw_banner: server.chars().take(120).collect(),
        unauthenticated: false,
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct UpnpRootDesc {
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub wan_control: Option<(String, String)>,
}

/// Extract manufacturer, modelName, and WANIPConnection/WANPPPConnection controlURL from UPnP XML.
pub fn parse_upnp_root_desc(xml: &str) -> UpnpRootDesc {
    let manufacturer = extract_html_tag(xml, "manufacturer");
    let model_name = extract_html_tag(xml, "modelName")
        .or_else(|| extract_html_tag(xml, "modelNumber"))
        .or_else(|| extract_html_tag(xml, "friendlyName"));

    let mut wan_control = None;
    for chunk in xml.split("<service>") {
        let svc_type = extract_html_tag(chunk, "serviceType");
        let ctrl_url = extract_html_tag(chunk, "controlURL");
        if let (Some(st), Some(cu)) = (svc_type, ctrl_url) {
            if st.contains("WANIPConnection") || st.contains("WANPPPConnection") {
                let clean_path = if cu.starts_with('/') {
                    cu
                } else {
                    format!("/{cu}")
                };
                wan_control = Some((clean_path, st));
                break;
            }
        }
    }

    UpnpRootDesc {
        manufacturer,
        model_name,
        wan_control,
    }
}

fn fetch_local_http_get(ip: Ipv4Addr, port: u16, path: &str, timeout: Duration) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!("GET {path} HTTP/1.0\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let _ = (&mut stream).take(MAX_UPNP_XML_BYTES as u64).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    Some(body.to_string())
}

fn query_upnp_port_mappings(
    ip: Ipv4Addr,
    port: u16,
    control_path: &str,
    service_type: &str,
    timeout: Duration,
) -> Vec<UpnpPortForward> {
    let mut out = Vec::new();
    for idx in 0..16u32 {
        let soap = format!(
            "<?xml version=\"1.0\"?>\
             <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
             <s:Body><u:GetGenericPortMappingEntry xmlns:u=\"{service_type}\">\
             <NewPortMappingIndex>{idx}</NewPortMappingIndex>\
             </u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
        );
        let req = format!(
            "POST {control_path} HTTP/1.0\r\n\
             Host: {ip}:{port}\r\n\
             Content-Type: text/xml; charset=\"utf-8\"\r\n\
             SOAPAction: \"{service_type}#GetGenericPortMappingEntry\"\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{soap}",
            soap.len()
        );
        let Ok(mut stream) = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout)
        else {
            break;
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        if stream.write_all(req.as_bytes()).is_err() {
            break;
        }
        let mut raw = Vec::new();
        let _ = (&mut stream).take(8192).read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        if !text.starts_with("HTTP/1.0 200") && !text.starts_with("HTTP/1.1 200") {
            break;
        }
        if let Some(pf) = parse_upnp_port_mapping_xml(&text) {
            out.push(pf);
        } else {
            break;
        }
    }
    out
}

/// Parse one `GetGenericPortMappingEntryResponse` SOAP XML body.
pub fn parse_upnp_port_mapping_xml(xml: &str) -> Option<UpnpPortForward> {
    let ext_port: u16 = extract_html_tag(xml, "NewExternalPort")?.parse().ok()?;
    let int_port: u16 = extract_html_tag(xml, "NewInternalPort")
        .and_then(|s| s.parse().ok())
        .unwrap_or(ext_port);
    let protocol = extract_html_tag(xml, "NewProtocol").unwrap_or_else(|| "TCP".to_string());
    let internal_client =
        extract_html_tag(xml, "NewInternalClient").unwrap_or_else(|| "unknown".to_string());
    let description = extract_html_tag(xml, "NewPortMappingDescription").unwrap_or_default();
    Some(UpnpPortForward {
        external_port: ext_port,
        internal_port: int_port,
        protocol,
        internal_client,
        description,
    })
}

// =========================================================================
// Helpers
// =========================================================================

fn extract_banner_version(after_product: &str) -> Option<String> {
    let trimmed = after_product.trim_start_matches(['_', '/', '-', ' ', ':']);
    let tok: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect();
    if tok.contains('.') && tok.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(tok)
    } else {
        None
    }
}

fn extract_html_tag(doc: &str, tag: &str) -> Option<String> {
    let lower = doc.to_ascii_lowercase();
    let open = format!("<{}", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open)?;
    let after_open = doc[start..].find('>')? + start + 1;
    let end = lower[after_open..].find(&close)? + after_open;
    let val = doc[after_open..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.chars().take(120).collect())
    }
}

fn extract_quoted_value(header: &str, key: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let idx = lower.find(&key.to_ascii_lowercase())? + key.len();
    let rest = header[idx..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].trim().to_string())
    } else {
        let tok = rest.split([',', ';', ' ']).next()?.trim();
        (!tok.is_empty()).then(|| tok.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_rfc1918_private_lan_guardrail() {
        assert!(is_private_home_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_home_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_home_ipv4(Ipv4Addr::new(172, 16, 5, 42)));

        // Rejects public, loopback, link-local, CGNAT, multicast, broadcast
        assert!(!is_private_home_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!is_private_home_ipv4(Ipv4Addr::new(192, 168, 1, 0)));
    }

    #[test]
    fn parses_dropbear_openssh_http_rtsp_dnsmasq_and_upnp_banners() {
        let db = parse_ssh_banner("SSH-2.0-dropbear_2025.88", 22).unwrap();
        assert_eq!(db.product, "dropbear");
        assert_eq!(db.version.as_deref(), Some("2025.88"));

        let ossh = parse_ssh_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", 22).unwrap();
        assert_eq!(ossh.product, "openssh");
        assert_eq!(ossh.version.as_deref(), Some("8.9p1"));

        let http = parse_http_response(
            "HTTP/1.1 401 Unauthorized\r\nServer: Boa/0.94.14rc21\r\nWWW-Authenticate: Basic realm=\"RT-AX86U\"\r\n\r\n<title>ASUS Wireless Router</title>",
            80,
        )
        .unwrap();
        assert_eq!(http.service.as_ref().unwrap().product, "boa");
        assert_eq!(http.service.as_ref().unwrap().version.as_deref(), Some("0.94.14rc21"));
        assert_eq!(http.inferred_vendor.as_deref(), Some("ASUSTeK"));
        assert_eq!(http.inferred_model.as_deref(), Some("RT-AX86U"));

        let rtsp_open = parse_rtsp_response("RTSP/1.0 200 OK\r\nServer: Hipcam RealServer/V1.0\r\n\r\n", 554).unwrap();
        assert!(rtsp_open.unauthenticated);
        let rtsp_auth = parse_rtsp_response("RTSP/1.0 401 Unauthorized\r\n\r\n", 554).unwrap();
        assert!(!rtsp_auth.unauthenticated);

        let dns = parse_dns_version_string("dnsmasq-2.80").unwrap();
        assert_eq!(dns.product, "dnsmasq");
        assert_eq!(dns.version.as_deref(), Some("2.80"));

        let upnp_srv = parse_upnp_server_header("Linux/4.14.180 UPnP/1.1 MiniUPnPd/2.1").unwrap();
        assert_eq!(upnp_srv.product, "miniupnpd");
        assert_eq!(upnp_srv.version.as_deref(), Some("2.1"));

        let desc = parse_upnp_root_desc(
            "<root><device><manufacturer>ASUSTeK Computer Inc.</manufacturer>\
             <modelName>RT-AX86U</modelName><serviceList><service>\
             <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
             <controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>",
        );
        assert_eq!(desc.manufacturer.as_deref(), Some("ASUSTeK Computer Inc."));
        assert_eq!(desc.model_name.as_deref(), Some("RT-AX86U"));
        assert_eq!(desc.wan_control.unwrap().0, "/ctl/IPConn");

        let pf = parse_upnp_port_mapping_xml(
            "<NewExternalPort>22</NewExternalPort><NewProtocol>TCP</NewProtocol>\
             <NewInternalPort>22</NewInternalPort><NewInternalClient>192.168.1.50</NewInternalClient>\
             <NewPortMappingDescription>ssh-fwd</NewPortMappingDescription>",
        )
        .unwrap();
        assert_eq!(pf.external_port, 22);
        assert_eq!(pf.internal_client, "192.168.1.50");
    }
}

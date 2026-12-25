//! Adversarial red-team tests for `minuki-radar` network & parser hardening:
//! - Non-RFC-1918 / cloud metadata / public IP refusal
//! - Spoofed DNS transaction ID & truncated/cyclic DNS compression pointer DoS
//! - Malicious oversized HTTP/XML responses & XSS/control-char injection in banners

use std::net::Ipv4Addr;
use std::time::Duration;

use minuki_radar::fingerprint::{
    fingerprint_lan_device, is_private_home_ipv4, parse_dns_txt_answer, parse_http_response,
    parse_rtsp_response, parse_ssh_banner, parse_upnp_root_desc,
};

#[test]
fn redteam_refuses_cloud_metadata_cgnat_and_public_ips_without_probing() {
    let forbidden = [
        Ipv4Addr::new(169, 254, 169, 254), // AWS/GCP/Azure metadata SSRF target
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(100, 64, 0, 1),      // Carrier-grade NAT
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(224, 0, 0, 251),     // Multicast
        Ipv4Addr::new(192, 168, 1, 255),   // Broadcast
    ];
    for ip in forbidden {
        assert!(!is_private_home_ipv4(ip), "must refuse {ip}");
        // Must return immediately with zero services probed
        let fp = fingerprint_lan_device(ip, true, Duration::from_millis(50));
        assert!(fp.services.is_empty(), "probed forbidden IP {ip}!");
    }
}

#[test]
fn redteam_dns_compression_pointer_loop_and_txid_spoof_never_hang_or_accept() {
    // Cyclic DNS pointer at offset 12 pointing to offset 12 (`0xC0 0x0C`) -> must return None instantly
    let mut cyclic = vec![0x4D, 0x4B, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    cyclic.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x03]);
    assert!(parse_dns_txt_answer(&cyclic, 0x4D4B).is_none());

    // Wrong TXID rejected even on otherwise valid response
    let mut wrong_txid = vec![0x99, 0x99, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    wrong_txid.extend_from_slice(&[0x00, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x04]);
    wrong_txid.extend_from_slice(b"bind");
    assert!(parse_dns_txt_answer(&wrong_txid, 0x4D4B).is_none());
}

#[test]
fn redteam_oversized_rogue_lan_banners_are_strictly_bounded() {
    let huge_ssh = format!("SSH-2.0-dropbear_2025.88-{}", "A".repeat(100_000));
    let ssh = parse_ssh_banner(&huge_ssh, 22).unwrap();
    assert!(ssh.raw_banner.len() <= 160);
    assert_eq!(ssh.version.as_deref(), Some("2025.88"));

    let huge_http = format!(
        "HTTP/1.1 200 OK\r\nServer: Boa/0.94 {}\r\n\r\n<title>{}</title>",
        "X".repeat(50_000),
        "Y".repeat(50_000)
    );
    let http = parse_http_response(&huge_http, 80).unwrap();
    assert!(http.service.unwrap().raw_banner.len() <= 140);

    let huge_xml = format!("<root><device><modelName>{}</modelName></device></root>", "Z".repeat(50_000));
    let desc = parse_upnp_root_desc(&huge_xml);
    assert!(desc.model_name.unwrap().len() <= 120);

    let huge_rtsp = format!("RTSP/1.0 200 OK\r\nServer: {}\r\n\r\n", "R".repeat(50_000));
    let rtsp = parse_rtsp_response(&huge_rtsp, 554).unwrap();
    assert!(rtsp.raw_banner.len() <= 120);
}

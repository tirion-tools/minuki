use base64::Engine as _;
use minuki_intel::{
    AdvisoryEntry, AdvisoryFeed, AdvisoryMatch, AdvisoryUrgency, DeviceFingerprint,
    InstalledSoftware, builtin_baseline_feed, evaluate_devices,
};
use minuki_radar::feed::sign_feed_with_pkcs8_b64;
use minuki_radar::fingerprint::{
    build_version_bind_query, parse_dns_txt_answer, parse_dns_version_string, parse_http_response,
    parse_rtsp_response, parse_ssh_banner, parse_upnp_port_mapping_xml, parse_upnp_root_desc,
    parse_upnp_server_header,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn ring_pkcs8_signer_cross_verifies_with_ed25519_dalek_verifier() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    let pkcs8_b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());

    let dir = std::env::temp_dir().join(format!("minuki-radar-sig-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let feed_path = dir.join("feed.json");
    let sig_path = dir.join("feed.json.sig");

    let feed = builtin_baseline_feed();
    let raw = serde_json::to_vec_pretty(&feed).unwrap();
    std::fs::write(&feed_path, &raw).unwrap();

    sign_feed_with_pkcs8_b64(&feed_path, &sig_path, &pkcs8_b64).expect("sign and self-verify");

    let sig_b64 = std::fs::read_to_string(&sig_path).unwrap();
    let sig_bytes: [u8; 64] = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .unwrap()
        .try_into()
        .unwrap();

    let verified = AdvisoryFeed::verify_and_load(&raw, &sig_bytes, &pubkey, feed.created_unix)
        .expect("ed25519-dalek strict verify must accept ring signature");
    assert_eq!(verified.advisories.len(), feed.advisories.len());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dns_version_bind_packet_and_synthetic_answer_roundtrip() {
    let q = build_version_bind_query(0x1234);
    assert_eq!(&q[0..2], &[0x12, 0x34]);

    // Construct a minimal synthetic DNS response answering `version.bind` with TXT "dnsmasq-2.80"
    let mut resp = q.clone();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, NOERROR
    resp[6] = 0x00;
    resp[7] = 0x01; // ANCOUNT=1
    // Answer: compression pointer 0xC00C, TYPE=TXT(16), CLASS=CH(3), TTL=0, RDLEN=13, len=12, "dnsmasq-2.80"
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&16u16.to_be_bytes());
    resp.extend_from_slice(&3u16.to_be_bytes());
    resp.extend_from_slice(&0u32.to_be_bytes());
    let txt = b"dnsmasq-2.80";
    resp.extend_from_slice(&((1 + txt.len()) as u16).to_be_bytes());
    resp.push(txt.len() as u8);
    resp.extend_from_slice(txt);

    let parsed_txt = parse_dns_txt_answer(&resp, 0x1234).expect("parsed TXT");
    assert_eq!(parsed_txt, "dnsmasq-2.80");
    let svc = parse_dns_version_string(&parsed_txt).expect("dnsmasq service");
    assert_eq!(svc.product, "dnsmasq");
    assert_eq!(svc.version.as_deref(), Some("2.80"));
}

#[test]
fn full_household_pipeline_flags_router_dropbear_dnsmasq_upnp_iphone_chrome_and_baby_monitor() {
    let mut feed = builtin_baseline_feed();
    feed.advisories.push(AdvisoryEntry {
        id: "MNK-FAST-APPLE-IOS".into(),
        cve: Some("CVE-2026-00001".into()),
        urgency: AdvisoryUrgency::Urgent,
        actively_exploited: true,
        matcher: AdvisoryMatch::OsVersion {
            os_family: "ios".into(),
            affected_below: "18.4".into(),
        },
        title: "Update your iPhone to iOS 18.4".into(),
        plain_summary: "Apple fixed an actively exploited issue.".into(),
        steps: vec!["Open Settings -> General -> Software Update.".into()],
        unpatchable_workaround: None,
        source_url: None,
    });
    feed.advisories.push(AdvisoryEntry {
        id: "MNK-FAST-CHROME".into(),
        cve: None,
        urgency: AdvisoryUrgency::Recommended,
        actively_exploited: false,
        matcher: AdvisoryMatch::AppVersion {
            app: "chrome".into(),
            affected_below: "135.0.0.0".into(),
        },
        title: "Update Google Chrome".into(),
        plain_summary: "A newer Chrome release is available.".into(),
        steps: vec!["Relaunch Chrome.".into()],
        unpatchable_workaround: None,
        source_url: None,
    });

    let pc = DeviceFingerprint {
        id: "local-host".into(),
        label: "This computer".into(),
        is_local_host: true,
        os_family: Some("ubuntu".into()),
        os_version: Some("24.04".into()),
        installed_apps: vec![InstalledSoftware {
            name: "chrome".into(),
            version: "133.0.6943.53".into(),
        }],
        ..Default::default()
    };

    let upnp_desc = parse_upnp_root_desc(
        "<root><device><manufacturer>ASUSTeK</manufacturer><modelName>RT-AX86U</modelName></device></root>",
    );
    let router = DeviceFingerprint {
        id: "gateway-192.168.1.1".into(),
        label: format!(
            "Your {} router ({})",
            upnp_desc.manufacturer.as_deref().unwrap(),
            upnp_desc.model_name.as_deref().unwrap()
        ),
        ip: Some("192.168.1.1".into()),
        mac_vendor: upnp_desc.manufacturer,
        model: upnp_desc.model_name,
        is_gateway: true,
        services: vec![
            parse_ssh_banner("SSH-2.0-dropbear_2025.88", 22).unwrap(),
            parse_dns_version_string("dnsmasq-2.80").unwrap(),
            parse_upnp_server_header("Linux/4.14 UPnP/1.1 MiniUPnPd/2.0").unwrap(),
        ],
        upnp_forwarded_ports: vec![
            parse_upnp_port_mapping_xml(
                "<NewExternalPort>22</NewExternalPort><NewInternalPort>22</NewInternalPort>\
                 <NewProtocol>TCP</NewProtocol><NewInternalClient>192.168.1.25</NewInternalClient>",
            )
            .unwrap(),
        ],
        ..Default::default()
    };

    let iphone = DeviceFingerprint {
        id: "lan-192.168.1.30".into(),
        label: "Mom's iPhone (192.168.1.30)".into(),
        ip: Some("192.168.1.30".into()),
        os_family: Some("ios".into()),
        os_version: Some("18.1.1".into()),
        model: Some("iPhone16,2".into()),
        ..Default::default()
    };

    let baby_monitor = DeviceFingerprint {
        id: "lan-192.168.1.44".into(),
        label: "Nursery Camera (192.168.1.44)".into(),
        ip: Some("192.168.1.44".into()),
        services: vec![
            parse_http_response("HTTP/1.0 200 OK\r\nServer: Boa/0.94.14rc21\r\n\r\n", 80)
                .unwrap()
                .service
                .unwrap(),
            parse_rtsp_response("RTSP/1.0 200 OK\r\nServer: BabyCam/1.0\r\n\r\n", 554).unwrap(),
        ],
        ..Default::default()
    };

    let findings = evaluate_devices(&[pc, router, iphone, baby_monitor], &feed);
    let ids: Vec<&str> = findings.iter().map(|f| f.advisory_id.as_str()).collect();
    for expected in [
        "MNK-ADV-DROPBEAR-001",
        "MNK-ADV-DNSMASQ-001",
        "MNK-ADV-MINIUPNPD-001",
        "MNK-POSTURE-ROUTER-SSH",
        "MNK-POSTURE-UPNP-22",
        "MNK-FAST-APPLE-IOS",
        "MNK-FAST-CHROME",
        "MNK-ADV-BOA-001",
        "MNK-POSTURE-RTSP-UNAUTH",
    ] {
        assert!(ids.contains(&expected), "missing {expected}; got {ids:?}");
    }
    // Urgent findings must always sort before Recommended findings
    assert_eq!(findings[0].urgency, AdvisoryUrgency::Urgent);
}

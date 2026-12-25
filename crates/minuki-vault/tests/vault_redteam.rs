use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use minuki_vault::{
    CanaryKind, CorrelationEngine, ExposureLevel, IncidentSeverity, OriginRisk, ProcessClass,
    ProcessIdentity, VaultEvent, VaultEventKind, VaultRuleId, VaultTargetKind, classify_process,
};

#[test]
fn redteam_masquerading_binaries_in_temp_and_downloads_never_bypass_allowlist() {
    let disguises = [
        ("chrome", "/tmp/chrome"),
        ("firefox", "/dev/shm/firefox"),
        ("systemd", "/var/tmp/systemd"),
        ("chrome.exe", r"C:\Users\alice\AppData\Local\Temp\chrome.exe"),
        ("msedge.exe", r"C:\Users\alice\Downloads\msedge.exe"),
        ("explorer.exe", r"C:\Users\Public\explorer.exe"),
    ];

    let mut engine = CorrelationEngine::new();
    for (i, (name, exe)) in disguises.iter().enumerate() {
        let p = ProcessIdentity {
            pid: 50_000 + i as u32,
            ppid: Some(1000),
            name: (*name).to_string(),
            exe_path: Some((*exe).to_string()),
            cmdline: vec![(*exe).to_string()],
        };
        let (class, origin) = classify_process(&p);
        assert_ne!(class, ProcessClass::VerifiedBrowser, "disguise bypassed: {exe}");
        assert_ne!(class, ProcessClass::SystemProtected, "disguise protected: {exe}");
        assert_eq!(origin, OriginRisk::TempOrDownloads, "origin missed: {exe}");

        let alert = engine
            .ingest(&VaultEvent {
                timestamp_secs: 5000 + i as u64,
                process: p,
                kind: VaultEventKind::RealVaultAccessed {
                    kind: VaultTargetKind::BrowserStore,
                    label: "Browser Login Data".into(),
                    path: PathBuf::from("/home/u/.config/google-chrome/Default/Login Data"),
                },
            })
            .expect("disguised binary reading real vault MUST alert");
        assert_eq!(alert.severity, IncidentSeverity::Critical);
        assert_eq!(alert.exposure, ExposureLevel::RealVaultTouched);
        assert!(alert.should_freeze_process);
        assert_eq!(alert.recovery_playbook.len(), 3);
    }
}

#[test]
fn correlation_window_respects_60_second_boundary_and_stays_quiet_on_lan() {
    let mut engine = CorrelationEngine::new();
    let proc_info = ProcessIdentity {
        pid: 61_000,
        ppid: Some(1),
        name: "unknown_tool".into(),
        exe_path: Some("/home/user/bin/unknown_tool".into()),
        cmdline: vec![],
    };

    // Canary hit at t = 100
    assert!(
        engine
            .ingest(&VaultEvent {
                timestamp_secs: 100,
                process: proc_info.clone(),
                kind: VaultEventKind::CanaryAccessed {
                    kind: CanaryKind::AwsCredentials,
                    path: PathBuf::from("/home/user/.config/minuki/canaries/.aws/credentials"),
                },
            })
            .is_some()
    );

    // Local LAN connection at t = 105 stays quiet
    assert!(
        engine
            .ingest(&VaultEvent {
                timestamp_secs: 105,
                process: proc_info.clone(),
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                    remote_port: 8080,
                },
            })
            .is_none()
    );

    // Public internet connection at t = 159 (within 60s) -> VaultThenEgressChain!
    let hit = engine
        .ingest(&VaultEvent {
            timestamp_secs: 159,
            process: proc_info.clone(),
            kind: VaultEventKind::OutboundConnect {
                remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                remote_port: 443,
            },
        })
        .expect("within 60s window must correlate");
    assert_eq!(hit.rule, VaultRuleId::VaultThenEgressChain);

    // Public internet connection at t = 250 (after 60s window) -> no spurious correlation!
    assert!(
        engine
            .ingest(&VaultEvent {
                timestamp_secs: 250,
                process: proc_info,
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                    remote_port: 443,
                },
            })
            .is_none()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_linux_open_fd_detection_and_safe_sigstop_containment_on_test_child() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use minuki_vault::{ContainmentAction, ContainmentMode, contain_process, plant_canaries_in};

    let dir = std::env::temp_dir().join(format!("minuki-vault-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let set = plant_canaries_in(&dir).expect("plant canaries");
    let canary_path = set.files[0].path.clone();

    // Spawn a benign test child (`sh -c 'exec 3<"$1"; sleep 15'`) that holds our decoy canary open.
    let mut child = Command::new("sh")
        .args(["-c", "exec 3<\"$1\"; sleep 15", "_", canary_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn test child");
    let child_pid = child.id();

    let mut found = None;
    for _ in 0..20 {
        let hits = minuki_vault::egress::find_processes_holding_paths(std::slice::from_ref(&canary_path));
        if let Some((proc_info, _)) = hits.into_iter().find(|(p, _)| p.pid == child_pid) {
            found = Some(proc_info);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let proc_info = found.expect("procfs open-fd attribution must catch child holding canary");
    let mut engine = CorrelationEngine::new();
    let alert = engine
        .ingest(&VaultEvent {
            timestamp_secs: 1000,
            process: proc_info.clone(),
            kind: VaultEventKind::CanaryAccessed {
                kind: set.files[0].kind,
                path: canary_path,
            },
        })
        .expect("canary hit alert");

    // Verify monitor mode never freezes
    let mon = contain_process(&proc_info, &alert, ContainmentMode::Monitor);
    assert_eq!(mon.action, ContainmentAction::AlertOnly);

    // Verify enforce mode pauses the test child cleanly with SIGSTOP
    let enf = contain_process(&proc_info, &alert, ContainmentMode::Enforce);
    assert_eq!(enf.action, ContainmentAction::Frozen, "got: {enf:?}");

    // Cleanly terminate and reap our test child
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

//! Silent behavioral infostealer correlation engine (zero firewall popups!).
//!
//! Correlates canary tripwires, unauthorized real-vault opens, and process-attributed
//! outbound internet egress within a sliding 60-second window. Produces calm plain-English
//! alerts and honest post-breach recovery playbooks (never shows a fake green checkmark if a
//! real credential vault was touched!).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::allowlist::{
    OriginRisk, ProcessClass, ProcessIdentity, classify_process, is_allowed_vault_accessor,
};
use crate::canary::CanaryKind;
use crate::egress::{
    is_official_telegram_client, is_public_internet_ip, is_telegram_drop_channel_ip,
};
use crate::vault_paths::VaultTargetKind;

/// Behavioral correlation window (seconds) linking a vault access to an outbound upload.
pub const CORRELATION_WINDOW_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Suspicious,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultRuleId {
    CanaryTripwireHit,
    UnauthorizedRealVaultAccess,
    VaultThenEgressChain,
    StealerTelegramDropChannel,
    TempDirNonWebEgress,
}

/// Honest assessment of whether any *real* user credential store was touched (controls whether
/// the Post-Breach Account Recovery Playbook is shown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureLevel {
    /// Caught on a decoy canary file or egress rule — no real browser/SSH vault was observed touched.
    CanaryOrEgressOnly,
    /// A real browser password/cookie store, SSH key, or cloud credential file was accessed by an
    /// unauthorized process — user MUST rotate affected sessions from a separate device!
    RealVaultTouched,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStep {
    pub step_number: u8,
    pub headline: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAlert {
    pub rule: VaultRuleId,
    pub severity: IncidentSeverity,
    pub exposure: ExposureLevel,
    pub should_freeze_process: bool,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub title: String,
    pub plain_summary: String,
    pub action: String,
    pub recovery_playbook: Vec<RecoveryStep>,
    pub technical_detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultEventKind {
    CanaryAccessed {
        kind: CanaryKind,
        path: PathBuf,
    },
    RealVaultAccessed {
        kind: VaultTargetKind,
        label: String,
        path: PathBuf,
    },
    OutboundConnect {
        remote_ip: IpAddr,
        remote_port: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEvent {
    pub timestamp_secs: u64,
    pub process: ProcessIdentity,
    pub kind: VaultEventKind,
}

#[derive(Debug, Clone, Default)]
struct PidHistory {
    last_canary_secs: Option<u64>,
    last_real_vault_secs: Option<u64>,
    touched_real_labels: Vec<String>,
}

/// Stateful per-PID behavioral correlator.
#[derive(Debug, Default)]
pub struct CorrelationEngine {
    by_pid: HashMap<u32, PidHistory>,
}

impl CorrelationEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prune stale PID records older than `CORRELATION_WINDOW_SECS * 2`.
    pub fn prune(&mut self, now_secs: u64) {
        let cutoff = now_secs.saturating_sub(CORRELATION_WINDOW_SECS * 2);
        self.by_pid.retain(|_, h| {
            h.last_canary_secs.is_some_and(|t| t >= cutoff)
                || h.last_real_vault_secs.is_some_and(|t| t >= cutoff)
        });
    }

    /// Ingest a single [`VaultEvent`] and return any triggered plain-English [`VaultAlert`].
    pub fn ingest(&mut self, ev: &VaultEvent) -> Option<VaultAlert> {
        let (class, origin) = classify_process(&ev.process);
        if class == ProcessClass::SystemProtected {
            return None;
        }

        match &ev.kind {
            VaultEventKind::CanaryAccessed { kind, path } => {
                // Zero legitimate software ever reads Minuki canary decoys!
                let hist = self.by_pid.entry(ev.process.pid).or_default();
                hist.last_canary_secs = Some(ev.timestamp_secs);
                let real_touched = hist.last_real_vault_secs.is_some();
                let exposure = if real_touched {
                    ExposureLevel::RealVaultTouched
                } else {
                    ExposureLevel::CanaryOrEgressOnly
                };
                Some(VaultAlert {
                    rule: VaultRuleId::CanaryTripwireHit,
                    severity: IncidentSeverity::Critical,
                    exposure,
                    should_freeze_process: true,
                    pid: ev.process.pid,
                    process_name: ev.process.name.clone(),
                    exe_path: ev.process.exe_path.clone(),
                    title: "Stopped a suspected password-stealing program".to_string(),
                    plain_summary: format!(
                        "An unexpected program ({}) tried to read Minuki's decoy {} — a strong sign of password-stealing malware.",
                        ev.process.name,
                        kind.label()
                    ),
                    action: "Keep the program paused and remove it, then run a full antivirus scan.".to_string(),
                    recovery_playbook: build_recovery_playbook(exposure),
                    technical_detail: format!(
                        "pid={} exe={} origin={origin:?} canary_path={}",
                        ev.process.pid,
                        ev.process.exe_path.as_deref().unwrap_or("unknown"),
                        path.display()
                    ),
                })
            }

            VaultEventKind::RealVaultAccessed { kind, label, path } => {
                if is_allowed_vault_accessor(&ev.process, *kind) {
                    return None;
                }
                let hist = self.by_pid.entry(ev.process.pid).or_default();
                hist.last_real_vault_secs = Some(ev.timestamp_secs);
                if !hist.touched_real_labels.contains(label) {
                    hist.touched_real_labels.push(label.clone());
                }

                let high_risk = matches!(
                    origin,
                    OriginRisk::TempOrDownloads | OriginRisk::DeletedOrUnknown
                ) || class == ProcessClass::ScriptOrLolbin;

                let severity = if high_risk {
                    IncidentSeverity::Critical
                } else {
                    IncidentSeverity::High
                };

                Some(VaultAlert {
                    rule: VaultRuleId::UnauthorizedRealVaultAccess,
                    severity,
                    exposure: ExposureLevel::RealVaultTouched,
                    should_freeze_process: high_risk,
                    pid: ev.process.pid,
                    process_name: ev.process.name.clone(),
                    exe_path: ev.process.exe_path.clone(),
                    title: format!("Unrecognized program accessed your {label}"),
                    plain_summary: format!(
                        "{} (not your normal web browser) opened your {label}. Because a real login or key file was opened, treat those accounts as potentially exposed.",
                        ev.process.name
                    ),
                    action: "Follow the 3-step account safety checklist below from your phone (not this computer).".to_string(),
                    recovery_playbook: build_recovery_playbook(ExposureLevel::RealVaultTouched),
                    technical_detail: format!(
                        "pid={} exe={} class={class:?} origin={origin:?} vault_path={}",
                        ev.process.pid,
                        ev.process.exe_path.as_deref().unwrap_or("unknown"),
                        path.display()
                    ),
                })
            }

            VaultEventKind::OutboundConnect {
                remote_ip,
                remote_port,
            } => {
                if !is_public_internet_ip(*remote_ip) {
                    return None;
                }
                // Normal verified browsers & standard dev tools stay 100% quiet on outbound traffic.
                if matches!(class, ProcessClass::VerifiedBrowser | ProcessClass::VerifiedDevTool) {
                    return None;
                }

                // Rule E1: VAULT_THEN_EGRESS — non-allowlisted process touched canary or real vault
                // within the last 60 seconds and is now connecting to the internet!
                if let Some(hist) = self.by_pid.get(&ev.process.pid) {
                    let recent_canary = hist
                        .last_canary_secs
                        .is_some_and(|t| ev.timestamp_secs.saturating_sub(t) <= CORRELATION_WINDOW_SECS);
                    let recent_real = hist
                        .last_real_vault_secs
                        .is_some_and(|t| ev.timestamp_secs.saturating_sub(t) <= CORRELATION_WINDOW_SECS);
                    if recent_canary || recent_real {
                        let exposure = if recent_real {
                            ExposureLevel::RealVaultTouched
                        } else {
                            ExposureLevel::CanaryOrEgressOnly
                        };
                        return Some(VaultAlert {
                            rule: VaultRuleId::VaultThenEgressChain,
                            severity: IncidentSeverity::Critical,
                            exposure,
                            should_freeze_process: true,
                            pid: ev.process.pid,
                            process_name: ev.process.name.clone(),
                            exe_path: ev.process.exe_path.clone(),
                            title: "Stopped a program trying to upload stolen login data".to_string(),
                            plain_summary: format!(
                                "{} accessed saved credential files and immediately tried to connect to the internet.",
                                ev.process.name
                            ),
                            action: if recent_real {
                                "Disconnect from the internet and follow the 3-step recovery checklist from your phone.".to_string()
                            } else {
                                "Minuki caught it on a decoy file before your real passwords were touched. Remove the program and run a full scan.".to_string()
                            },
                            recovery_playbook: build_recovery_playbook(exposure),
                            technical_detail: format!(
                                "pid={} exe={} remote={remote_ip}:{remote_port} recent_canary={recent_canary} recent_real={recent_real}",
                                ev.process.pid,
                                ev.process.exe_path.as_deref().unwrap_or("unknown"),
                            ),
                        });
                    }
                }

                // Rule E2: Commodity infostealer Telegram Bot API drop channel from non-Telegram,
                // non-browser temp/script binary!
                let suspicious_runner = matches!(
                    origin,
                    OriginRisk::TempOrDownloads | OriginRisk::DeletedOrUnknown
                ) || class == ProcessClass::ScriptOrLolbin;

                if suspicious_runner
                    && is_telegram_drop_channel_ip(*remote_ip)
                    && !is_official_telegram_client(&ev.process)
                {
                    return Some(VaultAlert {
                        rule: VaultRuleId::StealerTelegramDropChannel,
                        severity: IncidentSeverity::High,
                        exposure: ExposureLevel::CanaryOrEgressOnly,
                        should_freeze_process: true,
                        pid: ev.process.pid,
                        process_name: ev.process.name.clone(),
                        exe_path: ev.process.exe_path.clone(),
                        title: "Unusual program tried to send data to a Telegram bot server".to_string(),
                        plain_summary: format!(
                            "{} (running from a temporary or script location, not the Telegram app) connected to a Telegram server — a common way malware uploads stolen files.",
                            ev.process.name
                        ),
                        action: "Review this program and remove it if you did not expect it to run.".to_string(),
                        recovery_playbook: build_recovery_playbook(ExposureLevel::CanaryOrEgressOnly),
                        technical_detail: format!(
                            "pid={} exe={} origin={origin:?} telegram_remote={remote_ip}:{remote_port}",
                            ev.process.pid,
                            ev.process.exe_path.as_deref().unwrap_or("unknown"),
                        ),
                    });
                }

                // Rule E3: Binary running straight from Temp/Downloads making non-web egress (`!= 80, 443`)
                if matches!(origin, OriginRisk::TempOrDownloads | OriginRisk::DeletedOrUnknown)
                    && *remote_port != 80
                    && *remote_port != 443
                {
                    return Some(VaultAlert {
                        rule: VaultRuleId::TempDirNonWebEgress,
                        severity: IncidentSeverity::Suspicious,
                        exposure: ExposureLevel::CanaryOrEgressOnly,
                        should_freeze_process: false,
                        pid: ev.process.pid,
                        process_name: ev.process.name.clone(),
                        exe_path: ev.process.exe_path.clone(),
                        title: format!(
                            "A downloaded or temporary program ({}) opened an unusual internet connection",
                            ev.process.name
                        ),
                        plain_summary: "Programs running directly out of Downloads or temporary folders rarely need direct non-web internet connections.".to_string(),
                        action: "If you didn't intentionally run this file, close it and run an antivirus scan.".to_string(),
                        recovery_playbook: Vec::new(),
                        technical_detail: format!(
                            "pid={} exe={} origin={origin:?} remote={remote_ip}:{remote_port}",
                            ev.process.pid,
                            ev.process.exe_path.as_deref().unwrap_or("unknown"),
                        ),
                    });
                }

                None
            }
        }
    }
}

/// Honest post-breach recovery guidance (never hides real exposure behind a false "All clear!").
pub fn build_recovery_playbook(exposure: ExposureLevel) -> Vec<RecoveryStep> {
    match exposure {
        ExposureLevel::RealVaultTouched => vec![
            RecoveryStep {
                step_number: 1,
                headline: "Use your phone (not this computer) to sign out of important accounts".to_string(),
                detail: "Open Google, Apple, your email, and your bank on your phone and choose 'Sign out of all devices' so stolen cookies stop working immediately.".to_string(),
            },
            RecoveryStep {
                step_number: 2,
                headline: "Change those passwords from your phone".to_string(),
                detail: "Start with your primary email, banking, and password manager using unique passwords.".to_string(),
            },
            RecoveryStep {
                step_number: 3,
                headline: "Clean and restart this computer before signing back in".to_string(),
                detail: "Remove the flagged program, run a full system antivirus scan (e.g., Windows Defender), and restart before logging back into any accounts.".to_string(),
            },
        ],
        ExposureLevel::CanaryOrEgressOnly => vec![
            RecoveryStep {
                step_number: 1,
                headline: "Remove the paused program and run a full antivirus scan".to_string(),
                detail: "Minuki caught this on a decoy tripwire before observing access to your real browser vaults. Still remove the file and scan to be safe.".to_string(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn catches_canary_hit_and_vault_then_egress_chain_with_honest_recovery() {
        let mut engine = CorrelationEngine::new();
        let stealer = ProcessIdentity {
            pid: 9001,
            ppid: Some(1000),
            name: "invoice_viewer".into(),
            exe_path: Some("/tmp/invoice_viewer".into()),
            cmdline: vec!["/tmp/invoice_viewer".into()],
        };

        // 1. Stealer hits canary decoy -> Critical, CanaryOrEgressOnly, freeze = true
        let a1 = engine
            .ingest(&VaultEvent {
                timestamp_secs: 1000,
                process: stealer.clone(),
                kind: VaultEventKind::CanaryAccessed {
                    kind: CanaryKind::BrowserLoginData,
                    path: PathBuf::from("/home/u/.config/minuki/canaries/ChromeCanary/Login Data"),
                },
            })
            .expect("canary hit alert");
        assert_eq!(a1.rule, VaultRuleId::CanaryTripwireHit);
        assert_eq!(a1.severity, IncidentSeverity::Critical);
        assert_eq!(a1.exposure, ExposureLevel::CanaryOrEgressOnly);
        assert!(a1.should_freeze_process);

        // 2. Stealer also opens real Chrome Login Data -> RealVaultTouched + 3-step phone playbook!
        let a2 = engine
            .ingest(&VaultEvent {
                timestamp_secs: 1002,
                process: stealer.clone(),
                kind: VaultEventKind::RealVaultAccessed {
                    kind: VaultTargetKind::BrowserStore,
                    label: "Browser Login Data (Default)".into(),
                    path: PathBuf::from("/home/u/.config/google-chrome/Default/Login Data"),
                },
            })
            .expect("real vault alert");
        assert_eq!(a2.exposure, ExposureLevel::RealVaultTouched);
        assert_eq!(a2.recovery_playbook.len(), 3);

        // 3. Stealer immediately tries to upload to C2 -> VaultThenEgressChain + Critical + freeze
        let a3 = engine
            .ingest(&VaultEvent {
                timestamp_secs: 1005,
                process: stealer,
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                    remote_port: 443,
                },
            })
            .expect("vault-then-egress alert");
        assert_eq!(a3.rule, VaultRuleId::VaultThenEgressChain);
        assert_eq!(a3.severity, IncidentSeverity::Critical);
        assert_eq!(a3.exposure, ExposureLevel::RealVaultTouched);
        assert!(a3.should_freeze_process);
    }

    #[test]
    fn real_chrome_and_official_telegram_stay_completely_silent() {
        let mut engine = CorrelationEngine::new();
        let chrome = ProcessIdentity {
            pid: 2000,
            ppid: Some(1),
            name: "chrome".into(),
            exe_path: Some("/opt/google/chrome/chrome".into()),
            cmdline: vec![],
        };
        assert!(
            engine
                .ingest(&VaultEvent {
                    timestamp_secs: 100,
                    process: chrome.clone(),
                    kind: VaultEventKind::RealVaultAccessed {
                        kind: VaultTargetKind::BrowserStore,
                        label: "Browser Login Data".into(),
                        path: PathBuf::from("/home/u/.config/google-chrome/Default/Login Data"),
                    },
                })
                .is_none()
        );
        assert!(
            engine
                .ingest(&VaultEvent {
                    timestamp_secs: 101,
                    process: chrome,
                    kind: VaultEventKind::OutboundConnect {
                        remote_ip: IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220)),
                        remote_port: 443,
                    },
                })
                .is_none()
        );

        let telegram = ProcessIdentity {
            pid: 2001,
            ppid: Some(1),
            name: "telegram-desktop".into(),
            exe_path: Some("/usr/bin/telegram-desktop".into()),
            cmdline: vec![],
        };
        assert!(
            engine
                .ingest(&VaultEvent {
                    timestamp_secs: 102,
                    process: telegram,
                    kind: VaultEventKind::OutboundConnect {
                        remote_ip: IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220)),
                        remote_port: 443,
                    },
                })
                .is_none()
        );

        // Suspicious python3 connecting to Telegram Bot API -> caught!
        let py_stealer = ProcessIdentity {
            pid: 2002,
            ppid: Some(1),
            name: "python3".into(),
            exe_path: Some("/usr/bin/python3".into()),
            cmdline: vec!["python3".into(), "/tmp/grab.py".into()],
        };
        let hit = engine
            .ingest(&VaultEvent {
                timestamp_secs: 103,
                process: py_stealer,
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220)),
                    remote_port: 443,
                },
            })
            .expect("stealer telegram drop alert");
        assert_eq!(hit.rule, VaultRuleId::StealerTelegramDropChannel);
    }
}

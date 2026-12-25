//! `minuki-vault` — Silent post-execution infostealer containment & process-attributed
//! endpoint egress guard (no router access, no custom Windows kernel driver, zero firewall popups).
//!
//! Architecture:
//! - [`canary`]: Plants realistic, non-destructive decoy browser/AWS/SSH/wallet canary files
//!   that zero legitimate apps ever touch (~0% FP tripwire).
//! - [`vault_paths`]: Auto-discovers real Chromium/Firefox/SSH/AWS/Kube credential stores.
//! - [`allowlist`]: Canonical executable path verification + hard anti-brick system guardrails.
//! - [`egress`]: Cross-platform process-attributed live outbound socket observer (Linux `procfs`,
//!   Windows `GetExtendedTcpTable`).
//! - [`correlate`]: Behavioral infostealer kill-switch rules (`CanaryHit`, `VaultThenEgress`,
//!   `StealerDropChannel`, `TempDirRawEgress`) with honest post-breach recovery playbooks.
//! - [`contain`]: Safe process freeze (`monitor` dry-run vs `enforce` active freeze) with
//!   hard protection against ever freezing OS/desktop/browser processes.

pub mod allowlist;
pub mod canary;
pub mod contain;
pub mod correlate;
pub mod egress;
pub mod vault_paths;

pub use allowlist::{OriginRisk, ProcessClass, ProcessIdentity, classify_process, is_anti_brick_protected};
pub use canary::{CanaryFile, CanaryKind, CanarySet, plant_default_canaries, plant_canaries_in};
pub use contain::{ContainmentAction, ContainmentMode, ContainmentOutcome, contain_process};
pub use correlate::{
    CorrelationEngine, ExposureLevel, IncidentSeverity, RecoveryStep, VaultAlert, VaultEvent,
    VaultEventKind, VaultRuleId, build_recovery_playbook,
};
pub use egress::{OutboundConnection, list_outbound_connections};
pub use vault_paths::{VaultTarget, VaultTargetKind, discover_real_vault_paths};

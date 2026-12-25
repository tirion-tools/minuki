use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use minuki_vault::{
    ContainmentMode, CorrelationEngine, VaultAlert, VaultEvent, VaultEventKind, contain_process,
    discover_real_vault_paths, egress, list_outbound_connections, plant_default_canaries,
};
use notify::{EventKind, RecursiveMode, Watcher};

#[derive(Parser)]
#[command(
    name = "minuki-vault",
    version,
    about = "Silent post-execution infostealer containment & endpoint egress guard"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Plant or verify Minuki's decoy browser/AWS/SSH/wallet canary tripwires.
    Plant,
    /// Show current canary files, discovered real vaults, and active outbound connections.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Watch canaries, real browser/SSH vaults, and process-attributed outbound egress live.
    Watch {
        /// Actively freeze confirmed infostealer processes (default: monitor & alert only).
        #[arg(long)]
        enforce: bool,
        /// Polling interval in milliseconds for open-fd and outbound socket correlation.
        #[arg(long, default_value_t = 500)]
        poll_ms: u64,
    },
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Plant => match plant_default_canaries() {
            Ok(set) => {
                println!(
                    "Planted {} decoy canary tripwire file(s) (root: {}):",
                    set.files.len(),
                    set.root_dir.display()
                );
                for f in &set.files {
                    println!("  - [{}] {}", f.kind.label(), f.path.display());
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to plant canaries: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Status { json } => {
            // Strictly read-only: list existing vaults and live outbound sockets without writing files.
            let real_vaults = discover_real_vault_paths();
            let outbound = list_outbound_connections();

            if json {
                let doc = serde_json::json!({
                    "real_vaults": real_vaults,
                    "outbound_connections": outbound,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
                );
                return ExitCode::SUCCESS;
            }

            println!("Minuki Password & Cookie Vault Guard");
            println!("====================================");
            println!("Real browser/SSH/cloud vaults found: {}", real_vaults.len());
            for v in &real_vaults {
                println!("  - {} ({})", v.label, v.path.display());
            }
            println!("Live public outbound connections observed: {}", outbound.len());
            ExitCode::SUCCESS
        }
        Commands::Watch { enforce, poll_ms } => {
            let mode = if enforce {
                ContainmentMode::Enforce
            } else {
                ContainmentMode::Monitor
            };
            if let Err(e) = run_watch_loop(mode, Duration::from_millis(poll_ms.clamp(200, 5000))) {
                eprintln!("minuki-vault watch error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

fn run_watch_loop(mode: ContainmentMode, poll_interval: Duration) -> Result<(), String> {
    let canaries = plant_default_canaries()?;
    let real_vaults = discover_real_vault_paths();

    let mut watch_dirs: HashSet<PathBuf> = HashSet::new();
    for c in &canaries.files {
        if let Some(p) = c.path.parent() {
            watch_dirs.insert(p.to_path_buf());
        }
    }
    for v in &real_vaults {
        if let Some(p) = v.path.parent() {
            watch_dirs.insert(p.to_path_buf());
        }
    }

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .map_err(|e| format!("init filesystem watcher: {e}"))?;

    for dir in &watch_dirs {
        let _ = watcher.watch(dir, RecursiveMode::NonRecursive);
    }

    let watched_paths: Vec<PathBuf> = canaries
        .files
        .iter()
        .map(|c| c.path.clone())
        .chain(real_vaults.iter().map(|v| v.path.clone()))
        .collect();

    println!(
        "Minuki Vault Guard active (mode={mode:?}, {} canary file(s), {} real vault(s)).",
        canaries.files.len(),
        real_vaults.len()
    );

    let mut engine = CorrelationEngine::new();
    let mut seen_alerts: HashSet<(u32, String)> = HashSet::new();

    loop {
        let now = now_unix_secs();
        engine.prune(now);

        // 1. Drain any filesystem access/open/modify events from `notify`
        let mut fs_triggered = false;
        while let Ok(Ok(ev)) = rx.try_recv() {
            if matches!(ev.kind, EventKind::Access(_) | EventKind::Modify(_)) {
                fs_triggered = true;
            }
        }

        // 2. Attribute open file descriptors on watched canaries & real vaults
        if fs_triggered || now % 2 == 0 {
            for (proc_info, path) in egress::find_processes_holding_paths(&watched_paths) {
                if let Some(canary) = canaries.find_by_path(&path) {
                    if let Some(alert) = engine.ingest(&VaultEvent {
                        timestamp_secs: now,
                        process: proc_info.clone(),
                        kind: VaultEventKind::CanaryAccessed {
                            kind: canary.kind,
                            path: canary.path.clone(),
                        },
                    }) {
                        handle_alert(&proc_info, &alert, mode, &mut seen_alerts);
                    }
                } else if let Some(vault) = real_vaults.iter().find(|v| v.path == path) {
                    if let Some(alert) = engine.ingest(&VaultEvent {
                        timestamp_secs: now,
                        process: proc_info.clone(),
                        kind: VaultEventKind::RealVaultAccessed {
                            kind: vault.kind,
                            label: vault.label.clone(),
                            path: vault.path.clone(),
                        },
                    }) {
                        handle_alert(&proc_info, &alert, mode, &mut seen_alerts);
                    }
                }
            }
        }

        // 3. Process-attributed outbound egress correlation
        for conn in list_outbound_connections() {
            if let Some(alert) = engine.ingest(&VaultEvent {
                timestamp_secs: now,
                process: conn.process.clone(),
                kind: VaultEventKind::OutboundConnect {
                    remote_ip: conn.remote_ip,
                    remote_port: conn.remote_port,
                },
            }) {
                handle_alert(&conn.process, &alert, mode, &mut seen_alerts);
            }
        }

        std::thread::sleep(poll_interval);
    }
}

fn handle_alert(
    proc_info: &minuki_vault::ProcessIdentity,
    alert: &VaultAlert,
    mode: ContainmentMode,
    seen_alerts: &mut HashSet<(u32, String)>,
) {
    let key = (alert.pid, format!("{:?}", alert.rule));
    if !seen_alerts.insert(key) {
        return;
    }
    let outcome = contain_process(proc_info, alert, mode);
    let _ = minuki_vault::contain::record_incident(alert, &outcome);

    eprintln!("[MINUKI VAULT · {:?}] {}", alert.severity, alert.title);
    eprintln!("  {}", alert.plain_summary);
    eprintln!("  Action: {}", alert.action);
    eprintln!("  Containment: {:?} ({})", outcome.action, outcome.detail);
    for step in &alert.recovery_playbook {
        eprintln!("  Step {}: {} — {}", step.step_number, step.headline, step.detail);
    }
}

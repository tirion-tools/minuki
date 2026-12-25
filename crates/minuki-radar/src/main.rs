#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use minuki_intel::AdvisoryUrgency;
use minuki_radar::{RadarScanOptions, feed, run_scan};

#[derive(Parser)]
#[command(
    name = "minuki-radar",
    version,
    about = "Unprivileged home device fingerprinter & urgent security patch radar"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan this computer, your home router, and home Wi-Fi devices for urgent security fixes.
    Scan {
        /// Only check this computer and your home router (skip other LAN devices).
        #[arg(long)]
        gateway_only: bool,
        /// Skip mDNS discovery (faster in headless/CI environments).
        #[arg(long)]
        skip_mdns: bool,
        /// Emit machine-readable JSON instead of plain-English output.
        #[arg(long)]
        json: bool,
        /// Show technical details (banners, ports, versions) alongside plain-English guidance.
        #[arg(long)]
        verbose: bool,
        /// Use a local advisory JSON file instead of the cached signed feed.
        #[arg(long)]
        feed: Option<PathBuf>,
        /// Socket probe timeout in milliseconds (default: 900).
        #[arg(long, default_value_t = 900)]
        timeout_ms: u64,
    },
    /// Download and cryptographically verify the latest signed consumer advisory feed.
    UpdateFeed,
    /// Sign an advisory JSON feed with `MINUKI_RELEASE_SIGNING_KEY` (CI / release helper).
    SignFeed {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output_sig: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            gateway_only,
            skip_mdns,
            json,
            verbose,
            feed: feed_path,
            timeout_ms,
        } => {
            let advisory_feed = match feed::load_effective_feed(feed_path.as_deref()) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Error loading advisory feed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let opts = RadarScanOptions {
                gateway_only,
                skip_mdns,
                probe_timeout: Duration::from_millis(timeout_ms.clamp(100, 5000)),
                ..Default::default()
            };
            let report = run_scan(&opts, &advisory_feed);

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
                return ExitCode::SUCCESS;
            }

            print_plain_report(&report, verbose);
            ExitCode::SUCCESS
        }
        Commands::UpdateFeed => match feed::update_signed_feed() {
            Ok(f) => {
                println!(
                    "Verified and updated signed advisory feed ({} advisories, timestamp {}).",
                    f.advisories.len(),
                    f.created_unix
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Advisory feed update failed: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::SignFeed { input, output_sig } => {
            let Ok(key_b64) = std::env::var("MINUKI_RELEASE_SIGNING_KEY") else {
                eprintln!("MINUKI_RELEASE_SIGNING_KEY environment variable is required");
                return ExitCode::FAILURE;
            };
            match feed::sign_feed_with_pkcs8_b64(&input, &output_sig, &key_b64) {
                Ok(()) => {
                    println!("Signed and cross-verified {}", output_sig.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Signing failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn print_plain_report(report: &minuki_radar::RadarReport, verbose: bool) {
    println!("Minuki Home Device & Patch Radar");
    println!("================================");
    println!("Network: {}", report.home_network_note);
    println!("Devices checked: {}", report.devices.len());
    println!();

    if report.findings.is_empty() {
        println!("[OK] No urgent security updates or exposed home services found.");
    } else {
        let urgent = report
            .findings
            .iter()
            .filter(|f| f.urgency == AdvisoryUrgency::Urgent)
            .count();
        println!(
            "Found {} item(s) needing attention ({} urgent):",
            report.findings.len(),
            urgent
        );
        println!();
        for f in &report.findings {
            let badge = match f.urgency {
                AdvisoryUrgency::Urgent => "[URGENT]",
                AdvisoryUrgency::Recommended => "[RECOMMENDED]",
                AdvisoryUrgency::Info => "[INFO]",
            };
            println!("{badge} {}", f.title);
            println!("  Device: {}", f.device_label);
            println!("  Why: {}", f.plain_summary);
            for (i, step) in f.steps.iter().enumerate() {
                println!("  {}. {step}", i + 1);
            }
            if let Some(work) = &f.unpatchable_workaround {
                println!("  If no update exists: {work}");
            }
            if verbose {
                println!(
                    "  [Technical] id={} cve={} detail={}",
                    f.advisory_id,
                    f.cve.as_deref().unwrap_or("posture"),
                    f.technical_detail
                );
            }
            println!();
        }
    }

    if verbose {
        println!("Discovered Devices (local only, never uploaded):");
        for d in &report.devices {
            println!("  - {}", d.label);
            if let Some(v) = &d.os_version {
                println!(
                    "      OS: {} {v}",
                    d.os_family.as_deref().unwrap_or("unknown")
                );
            }
            for app in &d.installed_apps {
                println!("      App: {} {}", app.name, app.version);
            }
            for svc in &d.services {
                println!(
                    "      Service: {}/{} {} {} ({})",
                    svc.port,
                    svc.protocol,
                    svc.product,
                    svc.version.as_deref().unwrap_or(""),
                    svc.raw_banner
                );
            }
        }
    }
}

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use minuki_desktop::{LoopbackServer, collect_snapshot};

#[derive(Parser)]
#[command(
    name = "minuki-desktop",
    version,
    about = "Unified calm plain-English dashboard for Minuki Consumer Shield"
)]
struct Cli {
    /// Print a calm plain-English status summary in the terminal and exit.
    #[arg(long)]
    status: bool,

    /// Emit machine-readable JSON status and exit.
    #[arg(long)]
    json: bool,

    /// Do not automatically launch the system web browser when serving the local dashboard.
    #[arg(long)]
    no_open: bool,

    /// Skip LAN radar probe during initial startup (faster; click Rescan in the UI anytime).
    #[arg(long)]
    fast: bool,
}

fn main() -> ExitCode {
    let _sd = minuki_selfdefense::process::harden_current_process();
    let cli = Cli::parse();

    let snapshot = collect_snapshot(!cli.fast);

    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    if cli.status {
        println!("Minuki Consumer Shield — {}", snapshot.overall_headline);
        println!("================================================");
        for p in &snapshot.pillars {
            println!("  [{:?}] {}: {} — {}", p.color, p.name, p.status_label, p.plain_summary);
        }
        return ExitCode::SUCCESS;
    }

    let server = match LoopbackServer::bind() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to start local dashboard server: {e}");
            return ExitCode::FAILURE;
        }
    };

    let url = server.url();
    println!("Minuki Consumer Shield dashboard running locally (zero cloud):");
    println!("  {url}");
    if !cli.no_open {
        open_in_browser(&url);
    }

    if let Err(e) = server.serve_forever(snapshot) {
        eprintln!("Dashboard server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
}

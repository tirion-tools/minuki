#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod engine;
mod platform;

use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use engine::{GuardAction, GuardConfig, GuardEngine};
use platform::ControlCommand;

#[derive(Parser, Debug)]
#[command(
    name = "minuki-guard",
    version,
    about = "Event-driven local clipboard guard against ClickFix, FileFix, and copy-paste malware"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the event-driven clipboard guard daemon (default when no subcommand is given)
    Run {
        /// Additional HTTPS installer domain(s) or scoped repo paths to allowlist
        #[arg(long = "allow-domain", value_delimiter = ',')]
        allow_domains: Vec<String>,

        /// Seconds to retain a quarantined payload in RAM for explicit restore
        #[arg(long, default_value_t = 60)]
        quarantine_secs: u64,

        /// Disable Tier 2 POSIX Wasm sandbox fallback (use Tier 1 static engine only)
        #[arg(long)]
        no_sandbox: bool,
    },

    /// Query live status from a running minuki-guard daemon
    Status,

    /// Restore the most recently quarantined clipboard entry (within 60s TTL)
    Restore,

    /// Pause clipboard inspection temporarily
    Pause,

    /// Resume clipboard inspection
    Resume,

    /// Stop a running minuki-guard daemon cleanly
    Quit,

    /// Dry-run evaluate a string through the clipboard guard policy without touching the OS clipboard
    TestClip {
        /// Clipboard text to evaluate
        text: String,

        /// Additional HTTPS installer domain(s) to allowlist
        #[arg(long = "allow-domain", value_delimiter = ',')]
        allow_domains: Vec<String>,
    },
}

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        // Attach to parent terminal when invoked interactively (e.g. `minuki-guard test-clip`),
        // while staying completely windowless when auto-started via HKCU\...\Run.
        unsafe {
            windows_sys::Win32::System::Console::AttachConsole(
                windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
            );
        }
    }

    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Run {
        allow_domains: Vec::new(),
        quarantine_secs: 60,
        no_sandbox: false,
    }) {
        Commands::Run {
            allow_domains,
            quarantine_secs,
            no_sandbox,
        } => {
            // Apply OS-level self-defense (Linux PR_SET_DUMPABLE=0 / Windows restrictive Process DACL)
            let _sd = minuki_selfdefense::process::harden_current_process();
            let cfg = GuardConfig {
                quarantine_ttl: Duration::from_secs(quarantine_secs.clamp(5, 300)),
                allow_domains,
                use_posix_sandbox: !no_sandbox && cfg!(feature = "posix-sandbox"),
                ..GuardConfig::default()
            };
            match platform::run_daemon(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("minuki-guard: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Status => run_control(ControlCommand::Status),
        Commands::Restore => run_control(ControlCommand::Restore),
        Commands::Pause => run_control(ControlCommand::Pause),
        Commands::Resume => run_control(ControlCommand::Resume),
        Commands::Quit => run_control(ControlCommand::Quit),
        Commands::TestClip {
            text,
            allow_domains,
        } => {
            let cfg = GuardConfig {
                allow_domains,
                ..GuardConfig::default()
            };
            let mut engine = GuardEngine::new(cfg);
            match engine.on_clipboard_text(&text, std::time::Instant::now()) {
                GuardAction::Quarantine {
                    replacement,
                    title,
                    body,
                    ..
                } => {
                    println!("[QUARANTINE] {title}\n{body}\nReplacement: {replacement}");
                    ExitCode::from(2)
                }
                GuardAction::Warn { title, body, .. } => {
                    println!("[WARN] {title}\n{body}");
                    ExitCode::from(2)
                }
                GuardAction::Allow => {
                    println!("[ALLOW] Clean clipboard text.");
                    ExitCode::SUCCESS
                }
                GuardAction::Ignore => {
                    println!("[IGNORE] Skipped (empty/oversized/paused).");
                    ExitCode::SUCCESS
                }
            }
        }
    }
}

fn run_control(cmd: ControlCommand) -> ExitCode {
    match platform::send_control(cmd) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("minuki-guard: {err}");
            ExitCode::from(1)
        }
    }
}

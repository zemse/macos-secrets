//! `secrets` — the CLI client over the daemon IPC (Phase 3). Phase 0: skeleton
//! with `status` and `tui` wired; the full command set lands in Phase 3.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "secrets", version, about = "Hardware-backed secrets manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show daemon/agent and platform status.
    Status,
    /// Launch the terminal UI.
    Tui,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Status => {
            println!(
                "secrets {} (platform: {}, protocol: {}) — CLI lands in Phase 3",
                env!("CARGO_PKG_VERSION"),
                secrets_platform::platform_name(),
                secrets_proto::PROTOCOL_VERSION,
            );
        }
        Command::Tui => {
            if let Err(e) = secrets_tui::run() {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
}

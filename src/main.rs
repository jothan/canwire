// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::io::{self, Read as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use canwire::config::{Config, check_file_permissions};
use canwire::crypto::PrivateKey;

#[derive(Debug, Parser)]
#[command(
    name = "canwire",
    version,
    about = "Secure CAN network extender over QUIC"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a new Ed25519 private key (base64) and print it to stdout.
    Genkey,
    /// Derive an Ed25519 public key (base64) from a private key read on stdin.
    Pubkey,
    /// Validate a configuration file and check its permissions.
    Check {
        /// Path to the WireGuard-style INI configuration file.
        config: PathBuf,
    },
    /// Run the CANwire bridge in the foreground.
    Up {
        /// Path to the WireGuard-style INI configuration file.
        config: PathBuf,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Genkey => {
            let key = PrivateKey::generate().map_err(|e| e.to_string())?;
            println!("{}", key.to_base64().as_str());
            Ok(())
        }
        Command::Pubkey => {
            let mut input = Zeroizing::new(String::new());
            io::stdin()
                .read_to_string(&mut input)
                .map_err(|e| format!("failed to read private key from stdin: {e}"))?;
            let key = PrivateKey::from_base64(&input).map_err(|e| e.to_string())?;
            println!("{}", key.public_key());
            Ok(())
        }
        Command::Check { config } => {
            if let Some(warning) = check_file_permissions(&config).map_err(|e| e.to_string())? {
                eprintln!("warning: {warning}");
            }
            let cfg = Config::from_file(&config).map_err(|e| e.to_string())?;
            println!(
                "ok: mode={} interface={} pubkey={} peers={} rules={}",
                cfg.interface.mode,
                cfg.interface.interface,
                cfg.interface.private_key.public_key(),
                cfg.peers.len(),
                cfg.rules.len(),
            );
            Ok(())
        }
        Command::Up { config } => {
            if let Some(warning) = check_file_permissions(&config).map_err(|e| e.to_string())? {
                tracing::warn!("{warning}");
            }
            let _cfg = Config::from_file(&config).map_err(|e| e.to_string())?;
            Err("bridge runtime (`canwire up`) is scheduled for Phase 2".into())
        }
    }
}

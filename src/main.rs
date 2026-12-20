// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::io::{self, Read as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use canwire::client::run_client;
use canwire::config::{Config, Mode, check_file_permissions};
use canwire::crypto::PrivateKey;
use canwire::server::run_server;
use canwire::transport::BridgeStats;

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
        /// Path to the TOML configuration file.
        config: PathBuf,
    },
    /// Run the CANwire bridge in the foreground.
    Up {
        /// Path to the TOML configuration file.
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
            let cfg = Config::from_file(&config).map_err(|e| e.to_string())?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to start async runtime: {e}"))?;
            runtime.block_on(run_bridge(cfg))
        }
    }
}

async fn run_bridge(cfg: Config) -> Result<(), String> {
    let stats = Arc::new(BridgeStats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let signal_stats = Arc::clone(&stats);
    let signal_task = tokio::spawn(async move {
        handle_signals(shutdown_tx, signal_stats).await;
    });

    let result = match cfg.interface.mode {
        Mode::Server => run_server(cfg, Arc::clone(&stats), shutdown_rx)
            .await
            .map_err(|e| e.to_string()),
        Mode::Client => run_client(cfg, Arc::clone(&stats), shutdown_rx)
            .await
            .map_err(|e| e.to_string()),
    };

    signal_task.abort();
    let _ = signal_task.await;
    result
}

#[cfg(unix)]
async fn handle_signals(shutdown_tx: watch::Sender<bool>, stats: Arc<BridgeStats>) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(error = %err, "failed to register SIGTERM handler");
            None
        }
    };
    let mut sigusr1 = match signal(SignalKind::user_defined1()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(error = %err, "failed to register SIGUSR1 handler");
            None
        }
    };

    loop {
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    tracing::warn!(error = %err, "SIGINT handler error");
                }
                tracing::info!("received SIGINT; shutting down");
                let _ = shutdown_tx.send(true);
                return;
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await
                } else {
                    std::future::pending::<Option<()>>().await
                }
            } => {
                tracing::info!("received SIGTERM; shutting down");
                let _ = shutdown_tx.send(true);
                return;
            }
            _ = async {
                if let Some(ref mut s) = sigusr1 {
                    s.recv().await
                } else {
                    std::future::pending::<Option<()>>().await
                }
            } => {
                tracing::info!(stats = %stats.snapshot(), "bridge stats (SIGUSR1)");
            }
        }
    }
}

#[cfg(not(unix))]
async fn handle_signals(shutdown_tx: watch::Sender<bool>, _stats: Arc<BridgeStats>) {
    let _ = tokio::signal::ctrl_c().await;
    let _ = shutdown_tx.send(true);
}

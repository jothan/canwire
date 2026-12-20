// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::fs::OpenOptions;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, interval_at};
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

#[derive(Copy, Clone, Debug, ValueEnum)]
enum CliMode {
    Server,
    Client,
}

impl From<CliMode> for Mode {
    fn from(mode: CliMode) -> Self {
        match mode {
            CliMode::Server => Self::Server,
            CliMode::Client => Self::Client,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a starter server or client config with a fresh Ed25519 private key.
    Init {
        /// Instance role (`server` or `client`).
        mode: CliMode,
        /// CAN interface name (defaults to `can0` for server, `vcan0` for client).
        interface: Option<String>,
        /// Write the config to a new file with mode 0600 instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate a new Ed25519 private key (base64) and print it to stdout.
    Genkey,
    /// Derive an Ed25519 public key (base64) from a private key read on stdin.
    Pubkey,
    /// Generate a [[peer]] TOML block for the opposite side from an existing config.
    Genpeer {
        /// Path to the existing TOML configuration file.
        config: PathBuf,
    },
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
        Command::Init {
            mode,
            interface,
            output,
        } => {
            let key = PrivateKey::generate().map_err(|e| e.to_string())?;
            let toml = Config::init_toml(mode.into(), interface.as_deref(), &key)
                .map_err(|e| e.to_string())?;
            if let Some(path) = output {
                write_secret_file(&path, toml.as_bytes())?;
                eprintln!(
                    "wrote {} (public_key = {})",
                    path.display(),
                    key.public_key()
                );
            } else {
                print!("{}", toml.as_str());
            }
            Ok(())
        }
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
        Command::Genpeer { config } => {
            if let Some(warning) = check_file_permissions(&config).map_err(|e| e.to_string())? {
                eprintln!("warning: {warning}");
            }
            let peer_toml = Config::generate_peer_from_file(&config).map_err(|e| e.to_string())?;
            print!("{peer_toml}");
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

fn write_secret_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create '{}': {e}", path.display()))?;
    file.write_all(content)
        .map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

async fn run_bridge(cfg: Config) -> Result<(), String> {
    let stats = Arc::new(BridgeStats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stats_interval = cfg.interface.stats_interval_secs.map(Duration::from_secs);

    let signal_stats = Arc::clone(&stats);
    let signal_task = tokio::spawn(async move {
        handle_signals(shutdown_tx, signal_stats, stats_interval).await;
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
async fn handle_signals(
    shutdown_tx: watch::Sender<bool>,
    stats: Arc<BridgeStats>,
    stats_interval: Option<Duration>,
) {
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
    let mut ticker = stats_interval.map(|period| {
        let mut iv = interval_at(Instant::now() + period, period);
        iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
        iv
    });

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
            _ = async {
                if let Some(ref mut iv) = ticker {
                    iv.tick().await
                } else {
                    std::future::pending::<Instant>().await
                }
            } => {
                tracing::info!(stats = %stats.snapshot(), "bridge stats");
            }
        }
    }
}

#[cfg(not(unix))]
async fn handle_signals(
    shutdown_tx: watch::Sender<bool>,
    stats: Arc<BridgeStats>,
    stats_interval: Option<Duration>,
) {
    let mut ticker = stats_interval.map(|period| {
        let mut iv = interval_at(Instant::now() + period, period);
        iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
        iv
    });

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = shutdown_tx.send(true);
                return;
            }
            _ = async {
                if let Some(ref mut iv) = ticker {
                    iv.tick().await
                } else {
                    std::future::pending::<Instant>().await
                }
            } => {
                tracing::info!(stats = %stats.snapshot(), "bridge stats");
            }
        }
    }
}

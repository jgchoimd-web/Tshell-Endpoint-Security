use std::{
    io::IsTerminal,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use tshell_agent::{
    AgentState,
    api::{self, build_app},
    config::AgentConfig,
    events::AgentEventKind,
    watcher::run_watcher,
};
use tshell_core::RestoreOptions;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "tshell-agent",
    version,
    about = "Portable Tshell malware detection, observation, and quarantine agent",
    long_about = "Portable user-space malware detection, file observation, and reversible quarantine. This MVP does not provide kernel or pre-execution blocking."
)]
struct Cli {
    /// TOML configuration file. Relative data paths are resolved from its directory.
    #[arg(long, env = "TSHELL_CONFIG", default_value = "config/tshell.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the loopback API and, when configured, periodic snapshot file observation.
    Serve {
        /// Override the loopback listen address.
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// Serve this SPA directory on the same origin; missing directories fall back to API-only.
        #[arg(long)]
        ui_dir: Option<PathBuf>,
    },
    /// Recursively scan one file or directory on demand.
    Scan {
        path: PathBuf,
        /// Reversibly quarantine explicit high-confidence malicious detections.
        #[arg(long)]
        quarantine: bool,
    },
    /// Poll bounded filesystem snapshots and perform debounced rescans. This does not block execution.
    Watch {
        /// Paths to watch; uses config paths.watch_paths when omitted.
        paths: Vec<PathBuf>,
    },
    /// Inspect or restore reversible quarantine entries.
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommand,
    },
}

#[derive(Debug, Subcommand)]
enum QuarantineCommand {
    /// List quarantine metadata, newest first.
    List,
    /// Restore a quarantined object after SHA-256 revalidation.
    Restore {
        id: Uuid,
        /// Absolute restore path. Defaults to the recorded original path.
        #[arg(long)]
        destination: Option<PathBuf>,
        /// Atomically replace an existing regular file. Disabled by default.
        #[arg(long)]
        overwrite: bool,
        /// Required together with --overwrite to acknowledge replacement.
        #[arg(long)]
        confirm_overwrite: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("tshell=info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let mut config = load_config(&cli.config)?;
    match cli.command {
        Command::Serve { bind, ui_dir } => {
            if let Some(bind) = bind {
                config.server.bind = bind;
            }
            config.validate()?;
            serve(config, ui_dir).await
        }
        Command::Scan { path, quarantine } => {
            let state = AgentState::from_config(&config)?;
            let execution = state.scan(&path, quarantine).await?;
            println!("{}", serde_json::to_string_pretty(&execution)?);
            Ok(())
        }
        Command::Watch { paths } => watch(config, paths).await,
        Command::Quarantine { command } => quarantine(config, command).await,
    }
}

fn load_config(path: &Path) -> Result<AgentConfig> {
    if path.exists() {
        AgentConfig::load(path)
    } else {
        tracing::warn!(
            path = %path.display(),
            "config file is missing; using bounded safe defaults"
        );
        AgentConfig::defaults_for_path(path)
    }
}

async fn serve(config: AgentConfig, ui_dir: Option<PathBuf>) -> Result<()> {
    if config.server.bearer_token.is_none() && !std::io::stdout().is_terminal() {
        bail!(
            "non-interactive serve requires server.bearer_token in a service-only config file; refusing to write an ephemeral secret to captured stdout"
        );
    }
    let state = AgentState::from_config(&config)?;
    let watch_task = if config.paths.watch_paths.is_empty() {
        state.watcher_health.degraded.store(true, Ordering::Relaxed);
        state
            .events
            .push(AgentEventKind::WatcherDegraded {
                error: "no watch paths configured; on-demand scanning remains available".to_owned(),
                rescan_required: false,
            })
            .await;
        None
    } else {
        Some(spawn_watcher(
            &config,
            &state,
            config.paths.watch_paths.clone(),
        ))
    };

    let runtime = build_app(state, &config.server, ui_dir)?;
    if runtime.generated_token {
        // URL fragments are not sent in HTTP requests or access logs. This is
        // intentionally printed once to the controlling terminal, not tracing.
        println!(
            "Tshell one-time bootstrap URL: http://{}/#token={}",
            config.server.bind, runtime.bearer_token
        );
    }
    let result = api::serve(runtime.router, config.server.bind).await;
    if let Some(task) = watch_task {
        task.abort();
    }
    result
}

fn spawn_watcher(
    config: &AgentConfig,
    state: &AgentState,
    paths: Vec<PathBuf>,
) -> tokio::task::JoinHandle<()> {
    let watcher_config = config.watcher.clone();
    let scanner = Arc::clone(&state.scanner);
    let events = state.events.clone();
    let health = Arc::clone(&state.watcher_health);
    let excluded = vec![
        state.quarantine.root().to_path_buf(),
        config.paths.rules_file.clone(),
    ];
    tokio::spawn(async move {
        if let Err(error) = run_watcher(
            paths,
            excluded,
            watcher_config,
            scanner,
            events.clone(),
            Arc::clone(&health),
        )
        .await
        {
            health.active.store(false, Ordering::Relaxed);
            health.degraded.store(true, Ordering::Relaxed);
            events
                .push(AgentEventKind::WatcherDegraded {
                    error: error.to_string(),
                    rescan_required: true,
                })
                .await;
            tracing::error!(%error, "periodic snapshot observation stopped");
        }
    })
}

async fn watch(config: AgentConfig, requested_paths: Vec<PathBuf>) -> Result<()> {
    let paths = if requested_paths.is_empty() {
        config.paths.watch_paths.clone()
    } else {
        requested_paths
    };
    if paths.is_empty() {
        bail!("no watch paths supplied and paths.watch_paths is empty");
    }
    let state = AgentState::from_config(&config)?;
    let excluded = vec![
        state.quarantine.root().to_path_buf(),
        config.paths.rules_file.clone(),
    ];
    let watcher = run_watcher(
        paths,
        excluded,
        config.watcher,
        Arc::clone(&state.scanner),
        state.events.clone(),
        Arc::clone(&state.watcher_health),
    );
    tokio::pin!(watcher);
    tokio::select! {
        result = &mut watcher => result,
        signal = tokio::signal::ctrl_c() => {
            signal.context("cannot install shutdown signal handler")?;
            Ok(())
        }
    }
}

async fn quarantine(config: AgentConfig, command: QuarantineCommand) -> Result<()> {
    let state = AgentState::from_config(&config)?;
    match command {
        QuarantineCommand::List => {
            let manager = Arc::clone(&state.quarantine);
            let entries = tokio::task::spawn_blocking(move || manager.list()).await??;
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        QuarantineCommand::Restore {
            id,
            destination,
            overwrite,
            confirm_overwrite,
        } => {
            if overwrite && !confirm_overwrite {
                bail!("--overwrite requires --confirm-overwrite");
            }
            tracing::warn!(
                quarantine_id = %id,
                destination = ?destination,
                overwrite,
                "local quarantine restore requested"
            );
            let manager = Arc::clone(&state.quarantine);
            let entry = tokio::task::spawn_blocking(move || {
                manager.restore(
                    id,
                    RestoreOptions {
                        destination,
                        overwrite,
                    },
                )
            })
            .await??;
            println!("{}", serde_json::to_string_pretty(&entry)?);
        }
    }
    Ok(())
}

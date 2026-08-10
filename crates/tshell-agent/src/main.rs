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
    banner,
    config::AgentConfig,
    emergency::{EmergencyControl, ResetScope, reset},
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
        /// Open the dashboard in a native operating-system window instead of
        /// printing a URL for a browser. Requires the `desktop` build feature.
        #[arg(long)]
        window: bool,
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
    /// Emergency lockdown and reset controls.
    Emergency {
        #[command(subcommand)]
        command: EmergencyCommand,
    },
    /// Print the ASCII banner and the scope statement.
    Banner,
    /// Kernel-mediated pre-execution blocking (Linux, `enforce` feature).
    ///
    /// The kernel suspends each `execve` until Tshell answers. Requires
    /// CAP_SYS_ADMIN. Enforcement ends when this process exits, because the
    /// kernel then releases pending decisions as allow.
    Enforce {
        /// Mount points to enforce on. Marks are mount scoped.
        #[arg(long = "mount", required = true)]
        mounts: Vec<PathBuf>,
        /// Acknowledge enforcing on the root mount. A fail-closed policy
        /// covering `/` can make the machine unbootable.
        #[arg(long)]
        allow_root_mount: bool,
        /// Allow what cannot be classified instead of denying it.
        #[arg(long)]
        fail_open: bool,
        /// Per-decision budget. The calling process blocks for at most this.
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Subcommand)]
enum EmergencyCommand {
    /// Close the local API, stop observation, and refuse to start again.
    ///
    /// This is an off switch for the agent. It does not disconnect the machine
    /// from any network: the agent only ever bound loopback, and no user-space
    /// process can air-gap a host.
    Shutdown {
        /// Why lockdown was engaged. Recorded so it survives a restart.
        #[arg(long)]
        reason: String,
        /// Who or what engaged it, for the audit trail.
        #[arg(long)]
        by: Option<String>,
    },
    /// Show whether lockdown is engaged, and why.
    Status,
    /// Lift lockdown so the agent may run again.
    Clear {
        /// Required, because clearing this resumes a state an operator stopped.
        #[arg(long)]
        confirm: bool,
    },
    /// Return the agent to a clean runtime state.
    ///
    /// Quarantined files are preserved unless `--purge-quarantine` is given.
    Reset {
        /// Required acknowledgement.
        #[arg(long)]
        confirm: bool,
        /// Also permanently destroy every quarantined object and its metadata.
        /// Restoring those files afterwards becomes impossible.
        #[arg(long)]
        purge_quarantine: bool,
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
        Command::Serve {
            bind,
            ui_dir,
            window,
        } => {
            if let Some(bind) = bind {
                config.server.bind = bind;
            }
            config.validate()?;
            serve(config, ui_dir, window).await
        }
        Command::Scan { path, quarantine } => {
            let state = AgentState::from_config(&config)?;
            let execution = state.scan(&path, quarantine).await?;
            println!("{}", serde_json::to_string_pretty(&execution)?);
            Ok(())
        }
        Command::Watch { paths } => watch(config, paths).await,
        Command::Quarantine { command } => quarantine(config, command).await,
        Command::Emergency { command } => emergency(config, command).await,
        Command::Banner => {
            print!("{}", banner::startup_banner(env!("CARGO_PKG_VERSION")));
            Ok(())
        }
        Command::Enforce {
            mounts,
            allow_root_mount,
            fail_open,
            timeout_ms,
        } => enforce(config, mounts, allow_root_mount, fail_open, timeout_ms).await,
    }
}

#[cfg(all(target_os = "linux", feature = "enforce"))]
async fn enforce(
    config: AgentConfig,
    mounts: Vec<PathBuf>,
    allow_root_mount: bool,
    fail_open: bool,
    timeout_ms: u64,
) -> Result<()> {
    use std::time::Duration;
    use tshell_agent::enforce::{EnforcementPolicy, Enforcer, FailureMode};

    // Lockdown outranks enforcement: an operator who hit the emergency stop
    // must not have this open a new kernel decision path behind their back.
    if let Some(lockdown) = emergency_control(&config).state()? {
        bail!(
            "emergency lockdown is engaged since {} ({}); refusing to start enforcement",
            lockdown.engaged_at,
            lockdown.reason
        );
    }

    let state = AgentState::from_config(&config)?;
    let policy = EnforcementPolicy {
        mode: if fail_open {
            FailureMode::Open
        } else {
            FailureMode::Closed
        },
        decision_timeout: Duration::from_millis(timeout_ms),
        mounts,
        allow_root_mount,
        ..EnforcementPolicy::default()
    };
    let enforcer = Enforcer::new(policy, Arc::clone(&state.scanner), state.events.clone())?;

    eprintln!(
        "Kernel-mediated execution control is active. It stops the moment this\n\
         process exits: the kernel then releases pending decisions as ALLOW.\n\
         This is not an air gap and there is no Tshell code in ring 0."
    );
    tokio::select! {
        result = enforcer.run() => result,
        signal = tokio::signal::ctrl_c() => {
            signal.context("cannot install shutdown signal handler")?;
            eprintln!("enforcement stopped; executions are no longer being checked");
            Ok(())
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "enforce")))]
async fn enforce(
    _config: AgentConfig,
    _mounts: Vec<PathBuf>,
    _allow_root_mount: bool,
    _fail_open: bool,
    _timeout_ms: u64,
) -> Result<()> {
    bail!(
        "kernel-mediated enforcement is Linux-only and needs the `enforce` feature: \
         cargo build -p tshell-agent --features enforce. On Windows and macOS the \
         equivalent requires a signed kernel driver or a managed Apple entitlement, \
         neither of which this project ships."
    )
}

fn emergency_control(config: &AgentConfig) -> EmergencyControl {
    // The quarantine root is already created with private permissions, so the
    // marker inherits that protection instead of inventing a new location.
    EmergencyControl::new(&config.paths.quarantine_dir)
}

async fn emergency(config: AgentConfig, command: EmergencyCommand) -> Result<()> {
    let control = emergency_control(&config);
    match command {
        EmergencyCommand::Shutdown { reason, by } => {
            let state = control.engage(&reason, by)?;
            tracing::warn!(reason = %state.reason, "emergency lockdown engaged");
            println!("{}", serde_json::to_string_pretty(&state)?);
            println!();
            println!(
                "Lockdown engaged. The local API is closed and `serve` will refuse to\n\
                 start until `emergency clear --confirm` is run.\n\
                 This does NOT disconnect this machine from any network."
            );
            Ok(())
        }
        EmergencyCommand::Status => {
            match control.state()? {
                Some(state) => {
                    println!("{}", serde_json::to_string_pretty(&state)?);
                    println!("\nlockdown: ENGAGED");
                }
                None => println!("lockdown: not engaged"),
            }
            Ok(())
        }
        EmergencyCommand::Clear { confirm } => {
            if !confirm {
                bail!(
                    "clearing lockdown resumes an agent an operator deliberately stopped; pass --confirm"
                );
            }
            let state = control.clear()?;
            tracing::warn!(reason = %state.reason, "emergency lockdown cleared");
            println!(
                "Lockdown cleared. It had been engaged since {}.",
                state.engaged_at
            );
            Ok(())
        }
        EmergencyCommand::Reset {
            confirm,
            purge_quarantine,
        } => {
            if !confirm {
                bail!("reset changes agent state; pass --confirm");
            }
            // Make the irreversible branch loud and explicit before it runs.
            if purge_quarantine {
                tracing::warn!(
                    "permanently destroying all quarantined objects and metadata on operator request"
                );
            }
            let report = tokio::task::spawn_blocking(move || {
                reset(
                    &EmergencyControl::new(&config.paths.quarantine_dir),
                    &config.paths.quarantine_dir,
                    ResetScope { purge_quarantine },
                )
            })
            .await??;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !purge_quarantine {
                println!(
                    "\nQuarantined files were preserved. Use --purge-quarantine to destroy them."
                );
            }
            Ok(())
        }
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

async fn serve(config: AgentConfig, ui_dir: Option<PathBuf>, window: bool) -> Result<()> {
    // Checked before every other precondition. An operator who hit the
    // emergency stop must be told that, not handed an unrelated complaint about
    // configuration that they would then "fix" without realising why the agent
    // was actually refusing to run.
    let control = emergency_control(&config);
    if let Some(lockdown) = control.state()? {
        bail!(
            "emergency lockdown is engaged since {} ({}); refusing to open the local API. \
             Run `emergency clear --confirm` to resume.",
            lockdown.engaged_at,
            lockdown.reason
        );
    }
    // A native window receives its token by injection, so there is no captured
    // stdout to leak it to and no reason to demand a configured secret.
    if config.server.bearer_token.is_none() && !window && !std::io::stdout().is_terminal() {
        bail!(
            "non-interactive serve requires server.bearer_token in a service-only config file; refusing to write an ephemeral secret to captured stdout"
        );
    }
    if window && !cfg!(feature = "desktop") {
        bail!(
            "--window requires a build with the `desktop` feature: cargo run -p tshell-agent --features desktop -- --config <path> serve --window"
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
    if window {
        return serve_with_window(runtime, config.server.bind, watch_task).await;
    }
    if runtime.generated_token {
        // URL fragments are not sent in HTTP requests or access logs. This is
        // intentionally printed once to the controlling terminal, not tracing.
        println!(
            "Tshell one-time bootstrap URL: http://{}/#token={}",
            config.server.bind, runtime.bearer_token
        );
    }
    let lockdown_watch = tokio::spawn(watch_for_lockdown(control));
    let result = tokio::select! {
        served = api::serve(runtime.router, config.server.bind) => served,
        reason = lockdown_watch => {
            let reason = reason.unwrap_or_else(|_| "lockdown watcher stopped".to_owned());
            tracing::warn!(%reason, "shutting down the local API on emergency lockdown");
            Ok(())
        }
    };
    if let Some(task) = watch_task {
        task.abort();
    }
    result
}

/// Poll for a lockdown marker appearing while the agent is running.
///
/// Polling a file is deliberate: it means lockdown can be engaged by another
/// process, by a different user session, or from a script, without this process
/// having to expose a control channel that could itself be abused.
async fn watch_for_lockdown(control: EmergencyControl) -> String {
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let control = control.clone();
        let engaged = tokio::task::spawn_blocking(move || control.state())
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        if let Some(state) = engaged {
            return state.reason;
        }
    }
}

/// Serve the API on background tasks and own the main thread with the window
/// event loop, which most platforms require.
#[cfg(feature = "desktop")]
async fn serve_with_window(
    runtime: tshell_agent::api::ApiRuntime,
    bind: SocketAddr,
    watch_task: Option<tokio::task::JoinHandle<()>>,
) -> Result<()> {
    let token = runtime.bearer_token.clone();
    let server = tokio::spawn(async move { api::serve(runtime.router, bind).await });

    // Wait for the listener to accept before showing a window, so the first
    // load cannot race the bind and render a connection error.
    wait_for_listener(bind).await?;
    let result = tokio::task::block_in_place(|| tshell_agent::desktop::run_window(bind, &token));

    server.abort();
    if let Some(task) = watch_task {
        task.abort();
    }
    result
}

#[cfg(not(feature = "desktop"))]
async fn serve_with_window(
    _runtime: tshell_agent::api::ApiRuntime,
    _bind: SocketAddr,
    _watch_task: Option<tokio::task::JoinHandle<()>>,
) -> Result<()> {
    bail!("this binary was built without the `desktop` feature")
}

#[cfg(feature = "desktop")]
async fn wait_for_listener(bind: SocketAddr) -> Result<()> {
    use std::time::Duration;

    for _ in 0..100 {
        if tokio::net::TcpStream::connect(bind).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!("the local API did not start listening on {bind}")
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

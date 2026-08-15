pub mod api;
pub mod banner;
pub mod config;
#[cfg(feature = "desktop")]
pub mod desktop;
pub mod emergency;
#[cfg(all(target_os = "linux", feature = "enforce"))]
pub mod enforce;
pub mod events;
pub mod watcher;

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::Semaphore;
use tshell_core::{
    CompiledRuleSet, FileScanner, QuarantineEntry, QuarantineManager, ScanBatch, Verdict,
};

use crate::{
    config::AgentConfig,
    events::{AgentEventKind, EventStore, detection_count},
};

/// Whether this binary contains a kernel-mediated pre-execution enforcement
/// path at all.
///
/// This is a build capability, not a running state. `serve` never enforces —
/// enforcement is the separate `enforce` command holding its own fanotify
/// group — so a true value here means "this build could enforce if an operator
/// started it", never "executions are being blocked right now". The live layer
/// is reported separately as `layers.pre_execution_blocking`, which stays false
/// for the serving process.
pub const ENFORCEMENT_AVAILABLE: bool = cfg!(all(target_os = "linux", feature = "enforce"));

/// Observation health. Every field is read by `/api/status`, so the values must
/// describe what the sensor actually covers rather than what it intends to.
#[derive(Debug, Default)]
pub struct WatcherHealth {
    pub active: AtomicBool,
    pub degraded: AtomicBool,
    /// Set whenever coverage may have a hole: queue overflow, a dropped scan, a
    /// watcher error, or a fresh start. Only a complete reconciliation scan
    /// clears it.
    pub reconcile_pending: AtomicBool,
    pub reconcile_running: AtomicBool,
    /// Bumped on every new loss. A reconciliation pass may only clear
    /// `reconcile_pending` if the generation did not change while it ran.
    pub loss_generation: AtomicU64,
    pub coverage_losses: AtomicU64,
    pub reconciliations_completed: AtomicU64,
}

impl WatcherHealth {
    /// Record a coverage gap. Callers must never clear `degraded` directly;
    /// only a complete reconciliation may do that.
    pub fn record_loss(&self) {
        self.degraded.store(true, Ordering::Relaxed);
        self.reconcile_pending.store(true, Ordering::Relaxed);
        self.loss_generation.fetch_add(1, Ordering::Relaxed);
        self.coverage_losses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn needs_reconciliation(&self) -> bool {
        self.reconcile_pending.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
pub struct AgentState {
    pub started: Instant,
    pub scanner: Arc<FileScanner>,
    pub quarantine: Arc<QuarantineManager>,
    pub events: EventStore,
    pub watcher_health: Arc<WatcherHealth>,
    on_demand_slots: Arc<Semaphore>,
}

#[derive(Debug, Error)]
#[error("on-demand scan capacity is exhausted")]
pub struct ScanBusy;

#[derive(Debug, Serialize)]
pub struct ScanExecution {
    pub status: &'static str,
    pub scanned_files: usize,
    pub detections: usize,
    pub scan: ScanBatch,
    pub quarantined: Vec<QuarantineEntry>,
    pub quarantine_errors: Vec<String>,
}

impl AgentState {
    pub fn from_config(config: &AgentConfig) -> Result<Self> {
        config.validate()?;
        let rules = if config.paths.rules_file.exists() {
            CompiledRuleSet::from_path(&config.paths.rules_file).with_context(|| {
                format!(
                    "cannot load signature rules {}",
                    config.paths.rules_file.display()
                )
            })?
        } else {
            tracing::warn!(
                path = %config.paths.rules_file.display(),
                "rule file not found; starting with built-in heuristics only"
            );
            CompiledRuleSet::empty()
        };
        let scanner = FileScanner::new(config.scanner.clone(), rules)?;
        let quarantine =
            QuarantineManager::new(&config.paths.quarantine_dir).with_context(|| {
                format!(
                    "cannot initialize quarantine {}",
                    config.paths.quarantine_dir.display()
                )
            })?;
        Ok(Self {
            started: Instant::now(),
            scanner: Arc::new(scanner),
            quarantine: Arc::new(quarantine),
            events: EventStore::new(config.server.event_capacity),
            watcher_health: Arc::new(WatcherHealth::default()),
            on_demand_slots: Arc::new(Semaphore::new(config.watcher.max_concurrent_scans.min(4))),
        })
    }

    /// A pending reconciliation means at least one filesystem change was never
    /// classified, so the endpoint must not be reported as covered even though
    /// the watcher is running again.
    pub fn protection_level(&self) -> &'static str {
        if self.watcher_health.degraded.load(Ordering::Relaxed)
            || !self.watcher_health.active.load(Ordering::Relaxed)
            || self.watcher_health.needs_reconciliation()
        {
            "degraded"
        } else {
            // Portable user-space observation and on-demand scanning do not
            // provide pre-execution enforcement.
            "audit_only"
        }
    }

    pub async fn scan(&self, path: &Path, auto_quarantine: bool) -> Result<ScanExecution> {
        let _permit = Arc::clone(&self.on_demand_slots)
            .try_acquire_owned()
            .map_err(|_| ScanBusy)?;
        let scanner = Arc::clone(&self.scanner);
        let scan_path = path.to_path_buf();
        let scan = tokio::task::spawn_blocking(move || scanner.scan_path(scan_path)).await?;

        let detections = detection_count(&scan.results);
        self.events
            .push(AgentEventKind::ScanCompleted {
                root: scan.root.clone(),
                scanned_files: scan.scanned_files,
                detections,
                truncated: scan.truncated,
            })
            .await;
        for result in scan.results.iter().filter(|result| result.is_detected()) {
            self.events
                .push(AgentEventKind::Detection {
                    source: "on_demand".to_owned(),
                    result: result.clone(),
                })
                .await;
        }

        let mut quarantined = Vec::new();
        let mut quarantine_errors = Vec::new();
        if auto_quarantine {
            for result in scan
                .results
                .iter()
                .filter(|result| result.verdict == Verdict::Malicious)
            {
                let manager = Arc::clone(&self.quarantine);
                let target = result.path.clone();
                let summary = Some(
                    result
                        .signals
                        .iter()
                        .map(|signal| format!("{} ({})", signal.title, signal.code))
                        .collect::<Vec<_>>()
                        .join("; "),
                );
                let max_bytes = self.scanner.limits().max_file_size_bytes;
                let outcome = tokio::task::spawn_blocking(move || {
                    manager.quarantine_file_with_limit(&target, summary, max_bytes)
                })
                .await?;
                match outcome {
                    Ok(entry) => {
                        self.events
                            .push(AgentEventKind::Quarantined {
                                entry: entry.clone(),
                            })
                            .await;
                        quarantined.push(entry);
                    }
                    Err(error) => {
                        let error = error.to_string();
                        self.events
                            .push(AgentEventKind::QuarantineFailed {
                                path: result.path.clone(),
                                error: error.clone(),
                            })
                            .await;
                        quarantine_errors.push(format!("{}: {error}", result.path));
                    }
                }
            }
        }

        Ok(ScanExecution {
            status: if scan.truncated {
                "truncated"
            } else {
                "completed"
            },
            scanned_files: scan.scanned_files,
            detections,
            scan,
            quarantined,
            quarantine_errors,
        })
    }
}

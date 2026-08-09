use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use tokio::sync::{Mutex, Semaphore};
use tshell_core::{FileScanner, ScanCancellation, ScanResult, Severity, Verdict};
use walkdir::WalkDir;

use crate::{
    WatcherHealth,
    config::WatcherConfig,
    events::{AgentEventKind, EventStore},
};

/// Paths awaiting a debounced rescan. A change flood must cost bounded memory;
/// overflow is recorded as lost coverage and handed to reconciliation.
const MAX_PENDING_PATHS: usize = 20_000;
/// Raw observations retained by the ransomware window. The configured alert
/// threshold cannot exceed this cap.
const MAX_BURST_OBSERVATIONS: usize = 100_000;
const MAX_SNAPSHOT_ISSUES: usize = 8;
const DEBOUNCE_CEILING_MULTIPLIER: u32 = 10;
const MIN_DEBOUNCE_CEILING: Duration = Duration::from_secs(2);
const MAX_DEBOUNCE_CEILING: Duration = Duration::from_secs(30);
const SNAPSHOT_ERROR_REPORT_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct PendingChange {
    first_seen: Instant,
    last_seen: Instant,
    operation: &'static str,
}

/// Monotonic sliding-window detector for a burst of distinct file changes.
/// It is intentionally a warning heuristic, not attribution to a process.
#[derive(Debug)]
pub struct BurstDetector {
    window: Duration,
    threshold: usize,
    cooldown: Duration,
    max_observations: usize,
    observations: VecDeque<(Instant, PathBuf)>,
    counts: HashMap<PathBuf, usize>,
    last_alert: Option<Instant>,
    overflowed: bool,
}

impl BurstDetector {
    pub fn new(window: Duration, threshold: usize, cooldown: Duration) -> Self {
        Self::with_capacity(window, threshold, cooldown, MAX_BURST_OBSERVATIONS)
    }

    pub fn with_capacity(
        window: Duration,
        threshold: usize,
        cooldown: Duration,
        max_observations: usize,
    ) -> Self {
        Self {
            window,
            threshold,
            cooldown,
            max_observations: max_observations.max(1),
            observations: VecDeque::new(),
            counts: HashMap::new(),
            last_alert: None,
            overflowed: false,
        }
    }

    /// True once the observation buffer had to discard raw changes. The caller
    /// reports this as lost coverage instead of silently under-counting.
    pub fn take_overflowed(&mut self) -> bool {
        std::mem::take(&mut self.overflowed)
    }

    pub fn record(&mut self, now: Instant, path: PathBuf) -> Option<usize> {
        while let Some((observed, _)) = self.observations.front() {
            if now.saturating_duration_since(*observed) <= self.window {
                break;
            }
            self.expire_front();
        }
        while self.observations.len() >= self.max_observations {
            self.overflowed = true;
            self.expire_front();
        }
        self.observations.push_back((now, path.clone()));
        *self.counts.entry(path).or_insert(0) += 1;

        let cooldown_complete = self
            .last_alert
            .is_none_or(|last| now.saturating_duration_since(last) >= self.cooldown);
        if self.counts.len() >= self.threshold && cooldown_complete {
            self.last_alert = Some(now);
            Some(self.counts.len())
        } else {
            None
        }
    }

    fn expire_front(&mut self) {
        let Some((_, expired_path)) = self.observations.pop_front() else {
            return;
        };
        if let Some(count) = self.counts.get_mut(&expired_path) {
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&expired_path);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    size_bytes: u64,
    modified_ns: Option<i128>,
    created_ns: Option<i128>,
    readonly: bool,
}

impl FileFingerprint {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            size_bytes: metadata.len(),
            modified_ns: metadata.modified().ok().and_then(system_time_ns),
            created_ns: metadata.created().ok().and_then(system_time_ns),
            readonly: metadata.permissions().readonly(),
        }
    }
}

fn system_time_ns(time: SystemTime) -> Option<i128> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).ok(),
        Err(error) => i128::try_from(error.duration().as_nanos())
            .ok()
            .and_then(i128::checked_neg),
    }
}

#[derive(Debug, Default)]
struct FileSnapshot {
    files: HashMap<PathBuf, FileFingerprint>,
}

type ContentHashSnapshot = HashMap<PathBuf, String>;
type SharedContentBaseline = Arc<Mutex<Option<ContentHashSnapshot>>>;

#[derive(Debug)]
struct SnapshotOutcome {
    snapshot: FileSnapshot,
    complete: bool,
    cancelled: bool,
    entries_seen: usize,
    issues: Vec<String>,
}

impl SnapshotOutcome {
    fn new() -> Self {
        Self {
            snapshot: FileSnapshot::default(),
            complete: true,
            cancelled: false,
            entries_seen: 0,
            issues: Vec::new(),
        }
    }

    fn lose_coverage(&mut self, issue: impl Into<String>) {
        self.complete = false;
        if self.issues.len() < MAX_SNAPSHOT_ISSUES {
            self.issues.push(issue.into());
        }
    }

    fn issue_summary(&self) -> String {
        if self.issues.is_empty() {
            "snapshot traversal was incomplete".to_owned()
        } else {
            self.issues.join("; ")
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SnapshotLimits {
    recursive: bool,
    max_depth: usize,
    max_entries: usize,
    timeout: Duration,
}

#[derive(Debug, Clone)]
struct ObservedChange {
    path: PathBuf,
    operation: &'static str,
}

#[derive(Debug)]
struct DiffOutcome {
    changes: Vec<ObservedChange>,
    total_changes: usize,
    overflowed: bool,
}

/// Drop-based cancellation is important because `JoinHandle::abort` drops the
/// async watcher future but cannot forcibly stop a blocking filesystem call.
/// Snapshot and content loops check the cooperative token between entries and
/// read chunks.
struct WatcherLifetime {
    cancellation: ScanCancellation,
    health: Arc<WatcherHealth>,
}

impl Drop for WatcherLifetime {
    fn drop(&mut self) {
        self.cancellation.cancel();
        self.health.active.store(false, Ordering::Relaxed);
        self.health.record_loss();
    }
}

fn debounce_ceiling(debounce: Duration) -> Duration {
    (debounce * DEBOUNCE_CEILING_MULTIPLIER).clamp(MIN_DEBOUNCE_CEILING, MAX_DEBOUNCE_CEILING)
}

/// Cross-platform Tshell-owned observation loop.
///
/// It deliberately uses only ordinary filesystem metadata/traversal. It does
/// not ask vendor AV, cloud reputation, AMSI, XProtect, EndpointSecurity,
/// fanotify, or another native security-event API to decide whether a file
/// changed or is malicious.
#[allow(clippy::too_many_arguments)]
pub async fn run_watcher(
    paths: Vec<PathBuf>,
    excluded_paths: Vec<PathBuf>,
    config: WatcherConfig,
    scanner: Arc<FileScanner>,
    events: EventStore,
    health: Arc<WatcherHealth>,
) -> Result<()> {
    if paths.is_empty() {
        bail!("at least one watch path is required");
    }
    let (paths, excluded_paths) = prepare_paths(paths, excluded_paths)?;
    if paths.is_empty() {
        bail!("no watch path remains after canonicalization and exclusions");
    }

    let cancellation = ScanCancellation::default();
    health.active.store(true, Ordering::Relaxed);
    let _lifetime = WatcherLifetime {
        cancellation: cancellation.clone(),
        health: Arc::clone(&health),
    };
    events
        .push(AgentEventKind::WatcherStarted {
            paths: paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect(),
        })
        .await;
    if config.reconcile_on_start {
        health.record_loss();
        events
            .push(AgentEventKind::WatcherDegraded {
                error: "periodic observer started; files changed while the agent was stopped have not been classified".to_owned(),
                rescan_required: true,
            })
            .await;
    } else {
        health.degraded.store(false, Ordering::Relaxed);
    }

    let snapshot_limits = SnapshotLimits {
        recursive: config.recursive,
        max_depth: scanner.limits().max_depth,
        max_entries: config.max_snapshot_entries,
        timeout: Duration::from_millis(config.snapshot_timeout_ms),
    };
    let debounce = Duration::from_millis(config.debounce_ms);
    let ceiling = debounce_ceiling(debounce);
    let reconcile_interval = Duration::from_secs(config.reconcile_min_interval_secs);
    let full_reconcile_interval = Duration::from_secs(config.full_reconcile_interval_secs);
    let mut last_reconcile_started: Option<Instant> = None;
    let mut ticker = tokio::time::interval(Duration::from_millis(config.snapshot_interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut baseline: Option<FileSnapshot> = None;
    let mut pending: HashMap<PathBuf, PendingChange> = HashMap::new();
    let mut burst = BurstDetector::new(
        Duration::from_secs(config.ransomware_window_secs),
        config.ransomware_file_threshold,
        Duration::from_secs(config.alert_cooldown_secs),
    );
    let scan_slots = Arc::new(Semaphore::new(config.max_concurrent_scans));
    let content_baseline: SharedContentBaseline = Arc::new(Mutex::new(None));
    let mut last_snapshot_error_report: Option<Instant> = None;

    loop {
        ticker.tick().await;
        if cancellation.is_cancelled() {
            break;
        }

        let snapshot_roots = paths.clone();
        let snapshot_exclusions = excluded_paths.clone();
        let snapshot_cancellation = cancellation.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            build_snapshot(
                &snapshot_roots,
                &snapshot_exclusions,
                snapshot_limits,
                &snapshot_cancellation,
            )
        })
        .await
        .context("periodic snapshot task failed")?;
        if outcome.cancelled || cancellation.is_cancelled() {
            break;
        }

        if !outcome.complete {
            health.record_loss();
            let now = Instant::now();
            let should_report = last_snapshot_error_report.is_none_or(|last| {
                now.saturating_duration_since(last) >= SNAPSHOT_ERROR_REPORT_INTERVAL
            });
            if should_report {
                last_snapshot_error_report = Some(now);
                events
                    .push(AgentEventKind::WatcherDegraded {
                        error: format!(
                            "periodic snapshot incomplete after {} entries: {}",
                            outcome.entries_seen,
                            outcome.issue_summary()
                        ),
                        rescan_required: true,
                    })
                    .await;
            }
        } else {
            last_snapshot_error_report = None;
            let fresh = outcome.snapshot;
            if let Some(previous) = baseline.replace(fresh) {
                let current = baseline.as_ref().expect("snapshot was just replaced");
                let diff = diff_snapshots(&previous, current, config.max_changes_per_cycle);
                observe_changes(diff, &mut pending, &mut burst, &events, &health, &config).await;
            }
        }

        drain_ready_changes(
            &mut pending,
            debounce,
            ceiling,
            &scanner,
            &events,
            &health,
            &scan_slots,
            &cancellation,
        )
        .await;

        maybe_start_reconciliation(
            &paths,
            &excluded_paths,
            &scanner,
            &events,
            &health,
            snapshot_limits,
            &cancellation,
            reconcile_interval,
            full_reconcile_interval,
            config.max_changes_per_cycle,
            config.ransomware_file_threshold,
            Arc::clone(&content_baseline),
            &mut last_reconcile_started,
        );
    }

    events.push(AgentEventKind::WatcherStopped).await;
    Ok(())
}

fn prepare_paths(
    paths: Vec<PathBuf>,
    excluded_paths: Vec<PathBuf>,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut exclusions = Vec::new();
    for excluded in excluded_paths {
        let absolute = absolute_path(&excluded)?;
        exclusions.push(absolute.clone());
        if let Ok(canonical) = absolute.canonicalize() {
            exclusions.push(canonical);
        }
    }
    exclusions.sort();
    exclusions.dedup();

    let mut roots = Vec::new();
    for path in paths {
        let absolute = absolute_path(&path)?;
        let metadata = fs::symlink_metadata(&absolute)
            .with_context(|| format!("cannot inspect watch path {}", absolute.display()))?;
        if metadata.file_type().is_symlink() {
            bail!("watch path must not be a symlink: {}", absolute.display());
        }
        if !metadata.is_dir() && !metadata.is_file() {
            bail!(
                "watch path is not a regular file or directory: {}",
                absolute.display()
            );
        }
        let canonical = absolute
            .canonicalize()
            .with_context(|| format!("cannot canonicalize watch path {}", absolute.display()))?;
        if is_excluded(&canonical, &exclusions) {
            bail!(
                "watch path is inside an excluded security-data path: {}",
                canonical.display()
            );
        }
        roots.push(canonical);
    }
    roots.sort_by_key(|path| path.components().count());
    let mut deduplicated = Vec::<PathBuf>::new();
    for root in roots {
        if !deduplicated
            .iter()
            .any(|existing| root.starts_with(existing))
        {
            deduplicated.push(root);
        }
    }
    Ok((deduplicated, exclusions))
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn build_snapshot(
    roots: &[PathBuf],
    excluded_paths: &[PathBuf],
    limits: SnapshotLimits,
    cancellation: &ScanCancellation,
) -> SnapshotOutcome {
    let started = Instant::now();
    let deadline = started.checked_add(limits.timeout).unwrap_or(started);
    let effective_depth = if limits.recursive {
        limits.max_depth
    } else {
        1
    };
    let walker_depth = if limits.recursive {
        effective_depth.saturating_add(1)
    } else {
        effective_depth
    };
    let mut outcome = SnapshotOutcome::new();

    'roots: for root in roots {
        let mut walker = WalkDir::new(root)
            .follow_links(false)
            .max_depth(walker_depth)
            .into_iter();
        while let Some(item) = walker.next() {
            if cancellation.is_cancelled() {
                outcome.cancelled = true;
                outcome.lose_coverage("snapshot cancelled");
                break 'roots;
            }
            if Instant::now() >= deadline {
                outcome.lose_coverage(format!(
                    "snapshot exceeded its {} ms time budget",
                    limits.timeout.as_millis()
                ));
                break 'roots;
            }
            outcome.entries_seen = outcome.entries_seen.saturating_add(1);
            if outcome.entries_seen > limits.max_entries {
                outcome.lose_coverage(format!(
                    "snapshot exceeded its {} entry cap",
                    limits.max_entries
                ));
                break 'roots;
            }

            let entry = match item {
                Ok(entry) => entry,
                Err(error) => {
                    outcome.lose_coverage(format!("traversal error: {error}"));
                    continue;
                }
            };
            let path = entry.path();
            if limits.recursive && entry.depth() > effective_depth {
                outcome.lose_coverage(format!(
                    "depth cap reached below {}",
                    path.to_string_lossy()
                ));
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
            if is_excluded(path, excluded_paths) {
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
            if entry.file_type().is_symlink() {
                continue;
            }
            if entry.file_type().is_dir() {
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }

            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    outcome.snapshot.files.insert(
                        path.to_path_buf(),
                        FileFingerprint::from_metadata(&metadata),
                    );
                }
                Ok(_) => {
                    // A concurrent replacement became a symlink/special file;
                    // it is not followed and the next cycle will retry.
                    outcome.lose_coverage(format!(
                        "file type changed during snapshot: {}",
                        path.to_string_lossy()
                    ));
                }
                Err(error) => outcome.lose_coverage(format!(
                    "metadata error for {}: {error}",
                    path.to_string_lossy()
                )),
            }
        }
    }
    outcome.entries_seen = outcome.entries_seen.min(limits.max_entries);
    outcome
}

fn diff_snapshots(
    previous: &FileSnapshot,
    current: &FileSnapshot,
    max_changes: usize,
) -> DiffOutcome {
    let mut changes = Vec::with_capacity(max_changes.min(4096));
    let mut total_changes = 0usize;
    for path in previous.files.keys() {
        if !current.files.contains_key(path) {
            total_changes = total_changes.saturating_add(1);
            if changes.len() < max_changes {
                changes.push(ObservedChange {
                    path: path.clone(),
                    operation: "removed",
                });
            }
        }
    }
    for (path, fingerprint) in &current.files {
        let operation = match previous.files.get(path) {
            None => Some("created"),
            Some(previous) if previous != fingerprint => Some("modified"),
            Some(_) => None,
        };
        if let Some(operation) = operation {
            total_changes = total_changes.saturating_add(1);
            if changes.len() < max_changes {
                changes.push(ObservedChange {
                    path: path.clone(),
                    operation,
                });
            }
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    DiffOutcome {
        changes,
        total_changes,
        overflowed: total_changes > max_changes,
    }
}

fn diff_content_hashes(
    previous: &ContentHashSnapshot,
    current: &ContentHashSnapshot,
    max_changes: usize,
) -> DiffOutcome {
    let mut changes = Vec::with_capacity(max_changes.min(4096));
    let mut total_changes = 0usize;
    for path in previous.keys() {
        if !current.contains_key(path) {
            total_changes = total_changes.saturating_add(1);
            if changes.len() < max_changes {
                changes.push(ObservedChange {
                    path: path.clone(),
                    operation: "content_removed",
                });
            }
        }
    }
    for (path, digest) in current {
        let operation = match previous.get(path) {
            None => Some("content_created"),
            Some(previous_digest) if previous_digest != digest => Some("content_hash_changed"),
            Some(_) => None,
        };
        if let Some(operation) = operation {
            total_changes = total_changes.saturating_add(1);
            if changes.len() < max_changes {
                changes.push(ObservedChange {
                    path: path.clone(),
                    operation,
                });
            }
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    DiffOutcome {
        changes,
        total_changes,
        overflowed: total_changes > max_changes,
    }
}

async fn observe_changes(
    diff: DiffOutcome,
    pending: &mut HashMap<PathBuf, PendingChange>,
    burst: &mut BurstDetector,
    events: &EventStore,
    health: &Arc<WatcherHealth>,
    config: &WatcherConfig,
) {
    let now = Instant::now();
    let mut pending_overflowed = false;
    for change in diff.changes {
        if let Some(distinct_files) = burst.record(now, change.path.clone()) {
            events
                .push(AgentEventKind::RansomwareBurst {
                    distinct_files,
                    window_secs: config.ransomware_window_secs,
                    severity: Severity::High,
                    confidence: 0.72,
                    explanation: "Many distinct paths changed between bounded filesystem snapshots. This can indicate ransomware, but the portable build has no process attribution or pre-execution blocking.".to_owned(),
                })
                .await;
        }
        if let Some(existing) = pending.get_mut(&change.path) {
            existing.last_seen = now;
            existing.operation = change.operation;
        } else if pending.len() < MAX_PENDING_PATHS {
            pending.insert(
                change.path,
                PendingChange {
                    first_seen: now,
                    last_seen: now,
                    operation: change.operation,
                },
            );
        } else {
            pending_overflowed = true;
        }
    }

    if pending_overflowed {
        health.record_loss();
        events
            .push(AgentEventKind::WatcherDegraded {
                error: format!(
                    "more than {MAX_PENDING_PATHS} changed paths awaited classification; reconciliation is required"
                ),
                rescan_required: true,
            })
            .await;
    }

    if diff.overflowed {
        health.record_loss();
        events
            .push(AgentEventKind::WatcherDegraded {
                error: format!(
                    "snapshot diff contained {} changed paths; only {} were retained",
                    diff.total_changes, config.max_changes_per_cycle
                ),
                rescan_required: true,
            })
            .await;
    }
    if burst.take_overflowed() {
        health.record_loss();
        events
            .push(AgentEventKind::WatcherDegraded {
                error: "ransomware observation window overflowed; distinct-file counts may be undercounted".to_owned(),
                rescan_required: true,
            })
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn drain_ready_changes(
    pending: &mut HashMap<PathBuf, PendingChange>,
    debounce: Duration,
    ceiling: Duration,
    scanner: &Arc<FileScanner>,
    events: &EventStore,
    health: &Arc<WatcherHealth>,
    scan_slots: &Arc<Semaphore>,
    cancellation: &ScanCancellation,
) {
    let now = Instant::now();
    let ready: Vec<PathBuf> = pending
        .iter()
        .filter(|(_, change)| {
            now.saturating_duration_since(change.last_seen) >= debounce
                || now.saturating_duration_since(change.first_seen) >= ceiling
        })
        .map(|(path, _)| path.clone())
        .collect();

    for path in ready {
        let Some(change) = pending.remove(&path) else {
            continue;
        };
        events
            .push(AgentEventKind::FileChanged {
                path: path.to_string_lossy().into_owned(),
                operation: change.operation.to_owned(),
            })
            .await;
        let regular = fs::symlink_metadata(&path)
            .map(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
            .unwrap_or(false);
        if !regular {
            continue;
        }
        let Ok(permit) = Arc::clone(scan_slots).try_acquire_owned() else {
            health.record_loss();
            events
                .push(AgentEventKind::WatcherDegraded {
                    error: "periodic classification queue saturated; reconciliation is required"
                        .to_owned(),
                    rescan_required: true,
                })
                .await;
            continue;
        };
        let scanner = Arc::clone(scanner);
        let task_events = events.clone();
        let task_health = Arc::clone(health);
        let task_cancellation = cancellation.clone();
        tokio::spawn(async move {
            let scan_path = path.clone();
            let scan_cancellation = task_cancellation.clone();
            let result = tokio::task::spawn_blocking(move || {
                scanner.scan_file_cancellable(scan_path, &scan_cancellation)
            })
            .await;
            match result {
                Ok(result) if result.is_detected() => {
                    task_events
                        .push(AgentEventKind::Detection {
                            source: "periodic_snapshot".to_owned(),
                            result,
                        })
                        .await;
                }
                Ok(result) if matches!(result.verdict, Verdict::Skipped | Verdict::Error) => {
                    task_health.record_loss();
                    task_events
                        .push(AgentEventKind::WatcherDegraded {
                            error: format!(
                                "changed file could not be classified within limits: {}",
                                result.path
                            ),
                            rescan_required: true,
                        })
                        .await;
                }
                Ok(_) => {}
                Err(error) => {
                    task_health.record_loss();
                    task_events
                        .push(AgentEventKind::WatcherDegraded {
                            error: format!("periodic classification task failed: {error}"),
                            rescan_required: true,
                        })
                        .await;
                }
            }
            drop(permit);
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_start_reconciliation(
    roots: &[PathBuf],
    excluded_paths: &[PathBuf],
    scanner: &Arc<FileScanner>,
    events: &EventStore,
    health: &Arc<WatcherHealth>,
    snapshot_limits: SnapshotLimits,
    cancellation: &ScanCancellation,
    min_interval: Duration,
    full_interval: Duration,
    max_detections: usize,
    ransomware_threshold: usize,
    content_baseline: SharedContentBaseline,
    last_started: &mut Option<Instant>,
) {
    let now = Instant::now();
    let pending = health.needs_reconciliation();
    let Some(elapsed) = last_started.map(|started| now.saturating_duration_since(started)) else {
        if !pending {
            *last_started = Some(now);
            return;
        }
        start_reconciliation(
            roots,
            excluded_paths,
            scanner,
            events,
            health,
            snapshot_limits,
            cancellation,
            max_detections,
            ransomware_threshold,
            full_interval,
            Arc::clone(&content_baseline),
            last_started,
        );
        return;
    };
    if (pending && elapsed < min_interval) || (!pending && elapsed < full_interval) {
        return;
    }
    start_reconciliation(
        roots,
        excluded_paths,
        scanner,
        events,
        health,
        snapshot_limits,
        cancellation,
        max_detections,
        ransomware_threshold,
        full_interval,
        content_baseline,
        last_started,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_reconciliation(
    roots: &[PathBuf],
    excluded_paths: &[PathBuf],
    scanner: &Arc<FileScanner>,
    events: &EventStore,
    health: &Arc<WatcherHealth>,
    snapshot_limits: SnapshotLimits,
    cancellation: &ScanCancellation,
    max_detections: usize,
    ransomware_threshold: usize,
    content_window: Duration,
    content_baseline: SharedContentBaseline,
    last_started: &mut Option<Instant>,
) {
    if health
        .reconcile_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    *last_started = Some(Instant::now());
    let generation = health.loss_generation.load(Ordering::Relaxed);
    let roots = roots.to_vec();
    let excluded_paths = excluded_paths.to_vec();
    let scanner = Arc::clone(scanner);
    let events = events.clone();
    let health = Arc::clone(health);
    let cancellation = cancellation.clone();

    tokio::spawn(async move {
        events
            .push(AgentEventKind::ReconciliationStarted { roots: roots.len() })
            .await;
        let traversal_cancellation = cancellation.clone();
        let snapshot = tokio::task::spawn_blocking(move || {
            build_snapshot(
                &roots,
                &excluded_paths,
                snapshot_limits,
                &traversal_cancellation,
            )
        })
        .await;

        let scan = match snapshot {
            Ok(snapshot) if !snapshot.cancelled => {
                let scanner = Arc::clone(&scanner);
                let scan_cancellation = cancellation.clone();
                tokio::task::spawn_blocking(move || {
                    reconcile_snapshot(snapshot, &scanner, &scan_cancellation, max_detections)
                })
                .await
                .unwrap_or_else(|error| ReconciliationOutcome::failed(error.to_string()))
            }
            Ok(snapshot) => ReconciliationOutcome::failed(snapshot.issue_summary()),
            Err(error) => ReconciliationOutcome::failed(error.to_string()),
        };

        let ReconciliationOutcome {
            scanned_files,
            detection_count,
            detections,
            hashes,
            complete,
            error,
        } = scan;

        for result in detections {
            events
                .push(AgentEventKind::Detection {
                    source: "reconciliation".to_owned(),
                    result,
                })
                .await;
        }

        if !complete {
            health.record_loss();
            if let Some(error) = error {
                events
                    .push(AgentEventKind::WatcherDegraded {
                        error: format!("bounded reconciliation incomplete: {error}"),
                        rescan_required: true,
                    })
                    .await;
            }
        }

        let mut content_diff = None;
        if complete && health.loss_generation.load(Ordering::Relaxed) == generation {
            let mut baseline = content_baseline.lock().await;
            if let Some(previous) = baseline.as_ref() {
                let diff = diff_content_hashes(previous, &hashes, max_detections);
                if !diff.overflowed {
                    *baseline = Some(hashes);
                }
                content_diff = Some(diff);
            } else {
                *baseline = Some(hashes);
            }
        }

        if let Some(diff) = content_diff {
            if diff.overflowed {
                health.record_loss();
                events
                    .push(AgentEventKind::WatcherDegraded {
                        error: format!(
                            "content-hash reconciliation found {} changes; only {} audit events were retained",
                            diff.total_changes, max_detections
                        ),
                        rescan_required: true,
                    })
                    .await;
            }
            if diff.total_changes >= ransomware_threshold {
                events
                    .push(AgentEventKind::RansomwareBurst {
                        distinct_files: diff.total_changes,
                        window_secs: content_window.as_secs(),
                        severity: Severity::High,
                        confidence: 0.64,
                        explanation: "Full SHA-256 reconciliation found many distinct content changes since the prior bounded pass, including changes that metadata snapshots could miss. This is a warning heuristic without process attribution.".to_owned(),
                    })
                    .await;
            }
            for change in diff.changes {
                events
                    .push(AgentEventKind::FileChanged {
                        path: change.path.to_string_lossy().into_owned(),
                        operation: change.operation.to_owned(),
                    })
                    .await;
            }
        }

        let unchanged = health.loss_generation.load(Ordering::Relaxed) == generation;
        let coverage_restored = complete && unchanged;
        if coverage_restored {
            health.reconcile_pending.store(false, Ordering::Relaxed);
            if health.active.load(Ordering::Relaxed) {
                health.degraded.store(false, Ordering::Relaxed);
            }
        }
        health
            .reconciliations_completed
            .fetch_add(1, Ordering::Relaxed);
        health.reconcile_running.store(false, Ordering::Relaxed);
        events
            .push(AgentEventKind::ReconciliationCompleted {
                scanned_files,
                detections: detection_count,
                coverage_restored,
            })
            .await;
    });
}

#[derive(Debug)]
struct ReconciliationOutcome {
    scanned_files: usize,
    detection_count: usize,
    detections: Vec<ScanResult>,
    hashes: ContentHashSnapshot,
    complete: bool,
    error: Option<String>,
}

impl ReconciliationOutcome {
    fn failed(error: String) -> Self {
        Self {
            scanned_files: 0,
            detection_count: 0,
            detections: Vec::new(),
            hashes: HashMap::new(),
            complete: false,
            error: Some(error),
        }
    }
}

fn reconcile_snapshot(
    snapshot: SnapshotOutcome,
    scanner: &FileScanner,
    cancellation: &ScanCancellation,
    max_detections: usize,
) -> ReconciliationOutcome {
    let initial_complete = snapshot.complete;
    let initial_error = (!snapshot.complete).then(|| snapshot.issue_summary());
    let mut paths: Vec<(PathBuf, u64)> = snapshot
        .snapshot
        .files
        .into_iter()
        .map(|(path, fingerprint)| (path, fingerprint.size_bytes))
        .collect();
    paths.sort_by(|left, right| left.0.cmp(&right.0));
    let limits = scanner.limits();
    let started = Instant::now();
    let deadline = started
        .checked_add(Duration::from_millis(limits.max_scan_duration_ms))
        .unwrap_or(started);
    let mut complete = initial_complete;
    let mut error = initial_error;
    if paths.len() > limits.max_files {
        complete = false;
        error = Some(format!(
            "{} files exceed the scanner cap of {}",
            paths.len(),
            limits.max_files
        ));
        paths.truncate(limits.max_files);
    }

    let mut total_bytes = 0u64;
    let mut scanned_files = 0usize;
    let mut detection_count = 0usize;
    let mut detections = Vec::new();
    let mut hashes = HashMap::new();
    for (path, size) in paths {
        if cancellation.is_cancelled() {
            complete = false;
            error = Some("reconciliation cancelled".to_owned());
            break;
        }
        if Instant::now() >= deadline {
            complete = false;
            error = Some("reconciliation scan deadline exceeded".to_owned());
            break;
        }
        if total_bytes.saturating_add(size) > limits.max_total_bytes {
            complete = false;
            error = Some("reconciliation total-byte cap exceeded".to_owned());
            break;
        }
        total_bytes = total_bytes.saturating_add(size);
        let result = scanner.scan_file_cancellable(&path, cancellation);
        if let Some(sha256) = result.sha256.clone() {
            hashes.insert(path, sha256);
        }
        match result.verdict {
            Verdict::Clean => scanned_files += 1,
            Verdict::Suspicious | Verdict::Malicious => {
                scanned_files += 1;
                detection_count += 1;
                if detections.len() < max_detections {
                    detections.push(result);
                } else {
                    complete = false;
                    error = Some("reconciliation detection event cap exceeded".to_owned());
                }
            }
            Verdict::Skipped | Verdict::Error => {
                complete = false;
                if error.is_none() {
                    error = Some(format!("file could not be classified: {}", result.path));
                }
            }
        }
    }
    ReconciliationOutcome {
        scanned_files,
        detection_count,
        detections,
        hashes,
        complete,
        error,
    }
}

fn is_excluded(path: &Path, excluded_paths: &[PathBuf]) -> bool {
    excluded_paths
        .iter()
        .any(|excluded| path == excluded || path.starts_with(excluded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn limits() -> SnapshotLimits {
        SnapshotLimits {
            recursive: true,
            max_depth: 20,
            max_entries: 1_000,
            timeout: Duration::from_secs(2),
        }
    }

    #[test]
    fn burst_uses_distinct_files_and_cooldown() {
        let start = Instant::now();
        let mut detector = BurstDetector::new(Duration::from_secs(10), 3, Duration::from_secs(30));
        assert_eq!(detector.record(start, PathBuf::from("a")), None);
        assert_eq!(detector.record(start, PathBuf::from("a")), None);
        assert_eq!(detector.record(start, PathBuf::from("b")), None);
        assert_eq!(detector.record(start, PathBuf::from("c")), Some(3));
        assert_eq!(detector.record(start, PathBuf::from("d")), None);
        assert_eq!(
            detector.record(start + Duration::from_secs(31), PathBuf::from("x")),
            None
        );
    }

    #[test]
    fn slow_changes_age_out_of_window() {
        let start = Instant::now();
        let mut detector = BurstDetector::new(Duration::from_secs(2), 3, Duration::from_secs(1));
        assert_eq!(detector.record(start, PathBuf::from("a")), None);
        assert_eq!(
            detector.record(start + Duration::from_secs(3), PathBuf::from("b")),
            None
        );
        assert_eq!(
            detector.record(start + Duration::from_secs(6), PathBuf::from("c")),
            None
        );
    }

    #[test]
    fn burst_observations_are_bounded_and_report_the_overflow() {
        let start = Instant::now();
        let mut detector =
            BurstDetector::with_capacity(Duration::from_secs(600), 3, Duration::from_secs(600), 8);
        for index in 0..1_000 {
            detector.record(start, PathBuf::from(format!("file-{index}")));
        }
        assert!(detector.observations.len() <= 8);
        assert!(detector.counts.len() <= 8);
        assert!(detector.take_overflowed());
        assert!(!detector.take_overflowed());
    }

    #[test]
    fn burst_still_alerts_before_the_observation_cap_matters() {
        let start = Instant::now();
        let mut detector =
            BurstDetector::with_capacity(Duration::from_secs(10), 3, Duration::from_secs(30), 8);
        assert_eq!(detector.record(start, PathBuf::from("a")), None);
        assert_eq!(detector.record(start, PathBuf::from("b")), None);
        assert_eq!(detector.record(start, PathBuf::from("c")), Some(3));
    }

    #[test]
    fn debounce_ceiling_is_clamped_to_a_usable_range() {
        assert_eq!(
            debounce_ceiling(Duration::from_millis(400)),
            Duration::from_secs(4)
        );
        assert_eq!(
            debounce_ceiling(Duration::from_millis(50)),
            MIN_DEBOUNCE_CEILING
        );
        assert_eq!(
            debounce_ceiling(Duration::from_secs(10)),
            MAX_DEBOUNCE_CEILING
        );
    }

    #[test]
    fn a_continuously_touched_file_still_becomes_ready() {
        let debounce = Duration::from_millis(400);
        let ceiling = debounce_ceiling(debounce);
        let start = Instant::now();
        let mut change = PendingChange {
            first_seen: start,
            last_seen: start,
            operation: "modified",
        };
        let mut now = start;
        let mut became_ready = false;
        for _ in 0..200 {
            now += Duration::from_millis(100);
            change.last_seen = now;
            if now.saturating_duration_since(change.last_seen) >= debounce
                || now.saturating_duration_since(change.first_seen) >= ceiling
            {
                became_ready = true;
                break;
            }
        }
        assert!(became_ready);
        assert!(now.saturating_duration_since(start) <= ceiling + Duration::from_millis(100));
    }

    #[test]
    fn snapshot_diff_is_bounded_and_classifies_create_modify_remove() {
        let mut previous = FileSnapshot::default();
        previous.files.insert(
            PathBuf::from("removed"),
            FileFingerprint {
                size_bytes: 1,
                modified_ns: Some(1),
                created_ns: None,
                readonly: false,
            },
        );
        previous.files.insert(
            PathBuf::from("modified"),
            FileFingerprint {
                size_bytes: 1,
                modified_ns: Some(1),
                created_ns: None,
                readonly: false,
            },
        );
        let mut current = FileSnapshot::default();
        current.files.insert(
            PathBuf::from("modified"),
            FileFingerprint {
                size_bytes: 2,
                modified_ns: Some(2),
                created_ns: None,
                readonly: false,
            },
        );
        current.files.insert(
            PathBuf::from("created"),
            FileFingerprint {
                size_bytes: 1,
                modified_ns: Some(1),
                created_ns: None,
                readonly: false,
            },
        );
        let diff = diff_snapshots(&previous, &current, 2);
        assert_eq!(diff.total_changes, 3);
        assert_eq!(diff.changes.len(), 2);
        assert!(diff.overflowed);
    }

    #[test]
    fn full_hash_diff_catches_content_changes_hidden_from_metadata() {
        let path = PathBuf::from("same-size-and-timestamp");
        let previous = HashMap::from([(path.clone(), "a".repeat(64))]);
        let current = HashMap::from([(path.clone(), "b".repeat(64))]);
        let diff = diff_content_hashes(&previous, &current, 10);
        assert_eq!(diff.total_changes, 1);
        assert_eq!(diff.changes[0].path, path);
        assert_eq!(diff.changes[0].operation, "content_hash_changed");
    }

    #[test]
    fn snapshot_prunes_exclusions_and_honors_entry_caps() {
        let temp = tempdir().unwrap();
        let watched = temp.path().join("watched");
        let excluded = watched.join("quarantine");
        fs::create_dir_all(&excluded).unwrap();
        fs::write(watched.join("visible"), b"visible").unwrap();
        fs::write(excluded.join("hidden"), b"hidden").unwrap();
        let cancellation = ScanCancellation::default();
        let outcome = build_snapshot(
            std::slice::from_ref(&watched),
            std::slice::from_ref(&excluded),
            limits(),
            &cancellation,
        );
        assert!(outcome.complete);
        assert!(
            outcome
                .snapshot
                .files
                .contains_key(&watched.join("visible"))
        );
        assert!(
            !outcome
                .snapshot
                .files
                .contains_key(&excluded.join("hidden"))
        );

        let mut capped = limits();
        capped.max_entries = 1;
        let outcome = build_snapshot(&[watched], &[excluded], capped, &cancellation);
        assert!(!outcome.complete);
        assert!(outcome.snapshot.files.len() <= 1);
    }

    #[test]
    fn snapshot_cancellation_is_explicit() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("file"), b"content").unwrap();
        let cancellation = ScanCancellation::default();
        cancellation.cancel();
        let outcome = build_snapshot(&[temp.path().to_path_buf()], &[], limits(), &cancellation);
        assert!(outcome.cancelled);
        assert!(!outcome.complete);
    }
}

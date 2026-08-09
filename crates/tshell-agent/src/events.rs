use std::{collections::VecDeque, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tshell_core::{QuarantineEntry, ScanResult, Severity, Verdict};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    #[serde(flatten)]
    pub kind: AgentEventKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventView {
    pub id: Uuid,
    pub message: String,
    pub occurred_at: DateTime<Utc>,
    pub severity: String,
    pub category: String,
    pub details: AgentEventKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEventKind {
    ScanCompleted {
        root: String,
        scanned_files: usize,
        detections: usize,
        truncated: bool,
    },
    Detection {
        source: String,
        result: ScanResult,
    },
    Quarantined {
        entry: QuarantineEntry,
    },
    QuarantineFailed {
        path: String,
        error: String,
    },
    Restored {
        entry: QuarantineEntry,
    },
    FileChanged {
        path: String,
        operation: String,
    },
    RansomwareBurst {
        distinct_files: usize,
        window_secs: u64,
        severity: Severity,
        confidence: f32,
        explanation: String,
    },
    WatcherStarted {
        paths: Vec<String>,
    },
    WatcherDegraded {
        error: String,
        rescan_required: bool,
    },
    WatcherStopped,
    ReconciliationStarted {
        roots: usize,
    },
    ReconciliationCompleted {
        scanned_files: usize,
        detections: usize,
        /// False when the pass hit a scan limit or new loss arrived while it
        /// ran. The endpoint stays degraded in that case.
        coverage_restored: bool,
    },
    Notice {
        message: String,
    },
    #[serde(other)]
    Unknown,
}

/// How far into the ring an eviction may look for a routine victim.
const EVICTION_SCAN_WINDOW: usize = 512;

/// Events that explain a security decision must outlive routine noise. A
/// filesystem flood pushes thousands of `FileChanged` records; without this
/// split it would evict the detections and quarantine records that justify the
/// agent's actions from the bounded ring.
fn is_routine_event(kind: &AgentEventKind) -> bool {
    matches!(
        kind,
        AgentEventKind::FileChanged { .. }
            | AgentEventKind::Notice { .. }
            | AgentEventKind::Unknown
    )
}

#[derive(Debug, Clone)]
pub struct EventStore {
    inner: Arc<RwLock<VecDeque<AgentEvent>>>,
    capacity: usize,
}

impl EventStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(VecDeque::with_capacity(capacity.min(4096)))),
            capacity,
        }
    }

    pub async fn push(&self, kind: AgentEventKind) -> AgentEvent {
        let event = AgentEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            kind,
        };
        let mut events = self.inner.write().await;
        while events.len() >= self.capacity {
            // Drop the oldest routine event first and fall back to strict FIFO
            // only when the ring holds nothing but security-relevant records.
            // The search window keeps eviction O(1) under a sustained flood.
            let victim = events
                .iter()
                .take(EVICTION_SCAN_WINDOW)
                .position(|existing| is_routine_event(&existing.kind));
            match victim {
                Some(index) => events.remove(index),
                None => events.pop_front(),
            };
        }
        events.push_back(event.clone());
        event
    }

    pub async fn snapshot(&self, limit: usize) -> Vec<AgentEvent> {
        let events = self.inner.read().await;
        let take = limit.clamp(1, self.capacity);
        events.iter().rev().take(take).cloned().collect()
    }

    pub async fn snapshot_view(&self, limit: usize) -> Vec<EventView> {
        self.snapshot(limit)
            .await
            .into_iter()
            .map(AgentEvent::into_view)
            .collect()
    }
}

impl AgentEvent {
    fn into_view(self) -> EventView {
        let (message, severity, category) = match &self.kind {
            AgentEventKind::ScanCompleted {
                root,
                scanned_files,
                detections,
                truncated,
            } => (
                format!(
                    "Scan {root}: {scanned_files} files, {detections} detections{}",
                    if *truncated { " (truncated)" } else { "" }
                ),
                if *truncated { "medium" } else { "info" },
                "scan",
            ),
            AgentEventKind::Detection { source, result } => (
                format!(
                    "{} detection in {}: {}",
                    severity_name(result.severity),
                    result.path,
                    result
                        .signals
                        .first()
                        .map(|signal| signal.title.as_str())
                        .unwrap_or("suspicious content")
                ),
                severity_name(result.severity),
                if source == "periodic_snapshot" {
                    "snapshot_detection"
                } else {
                    "detection"
                },
            ),
            AgentEventKind::Quarantined { entry } => (
                format!("Quarantined {}", entry.original_path),
                "high",
                "quarantine",
            ),
            AgentEventKind::QuarantineFailed { path, error } => (
                format!("Could not quarantine {path}: {error}"),
                "high",
                "quarantine",
            ),
            AgentEventKind::Restored { entry } => (
                format!("Restored quarantine entry {}", entry.id),
                "medium",
                "restore",
            ),
            AgentEventKind::FileChanged { path, operation } => {
                (format!("File {operation}: {path}"), "info", "filesystem")
            }
            AgentEventKind::RansomwareBurst { distinct_files, .. } => (
                format!("Possible ransomware burst across {distinct_files} distinct files"),
                "high",
                "ransomware_heuristic",
            ),
            AgentEventKind::WatcherStarted { paths } => (
                format!(
                    "Periodic snapshot observation started for {} path(s)",
                    paths.len()
                ),
                "info",
                "watcher",
            ),
            AgentEventKind::WatcherDegraded { error, .. } => (
                format!("Periodic snapshot observation degraded: {error}"),
                "medium",
                "watcher",
            ),
            AgentEventKind::WatcherStopped => (
                "Periodic snapshot observation stopped".to_owned(),
                "medium",
                "watcher",
            ),
            AgentEventKind::ReconciliationStarted { roots } => (
                format!("Reconciliation scan started for {roots} watch root(s)"),
                "medium",
                "reconciliation",
            ),
            AgentEventKind::ReconciliationCompleted {
                scanned_files,
                detections,
                coverage_restored,
            } => (
                format!(
                    "Reconciliation scan finished: {scanned_files} files, {detections} detections{}",
                    if *coverage_restored {
                        ""
                    } else {
                        " (coverage still incomplete)"
                    }
                ),
                if *coverage_restored { "info" } else { "medium" },
                "reconciliation",
            ),
            AgentEventKind::Notice { message } => (message.clone(), "info", "system"),
            AgentEventKind::Unknown => ("Unknown agent event".to_owned(), "info", "unknown"),
        };
        EventView {
            id: self.id,
            message,
            occurred_at: self.timestamp,
            severity: severity.to_owned(),
            category: category.to_owned(),
            details: self.kind,
        }
    }
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn detection_count(results: &[ScanResult]) -> usize {
    results
        .iter()
        .filter(|result| matches!(result.verdict, Verdict::Suspicious | Verdict::Malicious))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_file_change_flood_cannot_evict_security_events() {
        let store = EventStore::new(64);
        store
            .push(AgentEventKind::RansomwareBurst {
                distinct_files: 42,
                window_secs: 10,
                severity: Severity::High,
                confidence: 0.72,
                explanation: "test".to_owned(),
            })
            .await;
        for index in 0..5_000 {
            store
                .push(AgentEventKind::FileChanged {
                    path: format!("/tmp/file-{index}"),
                    operation: "modify_or_rename".to_owned(),
                })
                .await;
        }

        let snapshot = store.snapshot(64).await;
        assert_eq!(snapshot.len(), 64);
        assert!(
            snapshot
                .iter()
                .any(|event| matches!(event.kind, AgentEventKind::RansomwareBurst { .. })),
            "the ransomware alert must survive a routine event flood"
        );
    }

    #[tokio::test]
    async fn security_events_still_age_out_in_order_when_the_ring_holds_only_those() {
        let store = EventStore::new(4);
        for index in 0..6 {
            store
                .push(AgentEventKind::QuarantineFailed {
                    path: format!("/tmp/file-{index}"),
                    error: "test".to_owned(),
                })
                .await;
        }
        let snapshot = store.snapshot(10).await;
        assert_eq!(snapshot.len(), 4);
        let newest = match &snapshot[0].kind {
            AgentEventKind::QuarantineFailed { path, .. } => path.clone(),
            other => panic!("unexpected event {other:?}"),
        };
        assert_eq!(newest, "/tmp/file-5");
    }
}

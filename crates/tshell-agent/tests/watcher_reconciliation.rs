use std::{
    fs,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use tempfile::tempdir;
use tshell_agent::{AgentState, config::AgentConfig, events::AgentEventKind, watcher::run_watcher};
use tshell_core::EICAR_TEST_FILE;

/// The portable watcher cannot see anything that changed while the agent was
/// stopped. Startup must therefore behave like any other coverage loss:
/// degraded until a reconciliation scan has actually classified the tree.
#[tokio::test]
async fn startup_reconciliation_classifies_files_written_while_the_agent_was_down() {
    let temp = tempdir().unwrap();
    let watched = temp.path().join("watched");
    fs::create_dir_all(&watched).unwrap();
    // A harmless standard test pattern, never real malware.
    fs::write(watched.join("eicar.com"), EICAR_TEST_FILE).unwrap();

    let mut config = AgentConfig::default();
    config.paths.quarantine_dir = temp.path().join("quarantine");
    config.paths.rules_file = temp.path().join("missing-rules.json");
    config.paths.watch_paths = vec![watched.clone()];
    config.server.ui_dir = None;
    config.watcher.debounce_ms = 50;
    config.watcher.reconcile_min_interval_secs = 5;
    config.validate().unwrap();

    let state = AgentState::from_config(&config).unwrap();
    assert_eq!(state.protection_level(), "degraded");

    let watcher = tokio::spawn(run_watcher(
        vec![watched.clone()],
        vec![state.quarantine.root().to_path_buf()],
        config.watcher.clone(),
        Arc::clone(&state.scanner),
        state.events.clone(),
        Arc::clone(&state.watcher_health),
    ));

    let deadline = Instant::now() + Duration::from_secs(60);
    while state.protection_level() != "audit_only" {
        assert!(
            Instant::now() < deadline,
            "reconciliation never restored observed coverage"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let events = state.events.snapshot(500).await;
    assert!(
        events.iter().any(|event| matches!(
            &event.kind,
            AgentEventKind::Detection { source, .. } if source == "reconciliation"
        )),
        "the pre-existing test file must be reported by the reconciliation pass"
    );
    assert!(
        events.iter().any(|event| matches!(
            &event.kind,
            AgentEventKind::ReconciliationCompleted {
                coverage_restored: true,
                ..
            }
        )),
        "a completed reconciliation must be recorded in the audit trail"
    );
    assert_eq!(
        state
            .watcher_health
            .reconciliations_completed
            .load(Ordering::Relaxed),
        1
    );

    watcher.abort();
}

/// A sensor that reports healthy again after losing events would hide a real
/// coverage hole, so a fresh loss must immediately re-degrade the endpoint.
#[tokio::test]
async fn a_new_coverage_loss_immediately_re_degrades_a_healthy_watcher() {
    let temp = tempdir().unwrap();
    let mut config = AgentConfig::default();
    config.paths.quarantine_dir = temp.path().join("quarantine");
    config.paths.rules_file = temp.path().join("missing-rules.json");
    config.server.ui_dir = None;
    let state = AgentState::from_config(&config).unwrap();

    state.watcher_health.active.store(true, Ordering::Relaxed);
    state
        .watcher_health
        .degraded
        .store(false, Ordering::Relaxed);
    assert_eq!(state.protection_level(), "audit_only");

    state.watcher_health.record_loss();
    assert_eq!(state.protection_level(), "degraded");
    assert!(state.watcher_health.needs_reconciliation());
    assert_eq!(
        state.watcher_health.coverage_losses.load(Ordering::Relaxed),
        1
    );

    // Clearing only the degraded flag must not be enough to claim coverage.
    state
        .watcher_health
        .degraded
        .store(false, Ordering::Relaxed);
    assert_eq!(state.protection_level(), "degraded");
}

/// An emergency stop that a service restart silently undoes is not an
/// emergency stop, so the refusal has to come from persisted state.
#[tokio::test]
async fn engaged_lockdown_blocks_a_fresh_agent_and_is_reversible() {
    use tshell_agent::emergency::{EmergencyControl, ResetScope, reset};

    let temp = tempdir().unwrap();
    let quarantine = temp.path().join("quarantine");
    let mut config = AgentConfig::default();
    config.paths.quarantine_dir = quarantine.clone();
    config.paths.rules_file = temp.path().join("missing-rules.json");
    config.server.ui_dir = None;

    // Building state creates the private store the marker lives in.
    let _state = AgentState::from_config(&config).unwrap();
    let control = EmergencyControl::new(&quarantine);
    assert!(!control.is_engaged());

    control
        .engage("integration test", Some("test".to_owned()))
        .unwrap();

    // A brand-new handle stands in for the next process start.
    assert!(EmergencyControl::new(&quarantine).is_engaged());

    // Quarantined data must survive a reset that was not asked to purge it.
    fs::create_dir_all(quarantine.join("metadata")).unwrap();
    fs::write(quarantine.join("metadata").join("keep.json"), b"{}").unwrap();
    let report = reset(
        &control,
        &quarantine,
        ResetScope {
            purge_quarantine: false,
        },
    )
    .unwrap();
    assert!(report.lockdown_cleared);
    assert!(quarantine.join("metadata").join("keep.json").exists());
    assert!(!EmergencyControl::new(&quarantine).is_engaged());
}

/// Proves that change detection is produced by Tshell's own snapshot diff and
/// still drives both classification and the distinct-file ransomware warning.
#[tokio::test]
async fn periodic_snapshot_detects_new_files_and_a_distinct_file_burst() {
    let temp = tempdir().unwrap();
    let watched = temp.path().join("watched");
    fs::create_dir_all(&watched).unwrap();

    let mut config = AgentConfig::default();
    config.paths.quarantine_dir = temp.path().join("quarantine");
    config.paths.rules_file = temp.path().join("missing-rules.json");
    config.paths.watch_paths = vec![watched.clone()];
    config.server.ui_dir = None;
    config.watcher.reconcile_on_start = false;
    config.watcher.snapshot_interval_ms = 100;
    config.watcher.snapshot_timeout_ms = 2_000;
    config.watcher.debounce_ms = 50;
    config.watcher.ransomware_file_threshold = 3;
    config.watcher.max_changes_per_cycle = 100;
    config.validate().unwrap();

    let state = AgentState::from_config(&config).unwrap();
    let watcher = tokio::spawn(run_watcher(
        vec![watched.clone()],
        vec![state.quarantine.root().to_path_buf()],
        config.watcher.clone(),
        Arc::clone(&state.scanner),
        state.events.clone(),
        Arc::clone(&state.watcher_health),
    ));

    // Allow the first periodic snapshot to establish a baseline.
    tokio::time::sleep(Duration::from_millis(250)).await;
    fs::write(watched.join("eicar.com"), EICAR_TEST_FILE).unwrap();
    fs::write(watched.join("second.txt"), b"second").unwrap();
    fs::write(watched.join("third.txt"), b"third").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let events = state.events.snapshot(500).await;
        let detected = events.iter().any(|event| {
            matches!(
                &event.kind,
                AgentEventKind::Detection { source, .. } if source == "periodic_snapshot"
            )
        });
        let burst = events
            .iter()
            .any(|event| matches!(event.kind, AgentEventKind::RansomwareBurst { .. }));
        if detected && burst {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "snapshot detection did not arrive"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    watcher.abort();
    let _ = watcher.await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.watcher_health.active.load(Ordering::Relaxed) {
        assert!(
            Instant::now() < deadline,
            "watcher cancellation was not observed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(state.watcher_health.needs_reconciliation());
}

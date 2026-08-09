use std::{fs, net::SocketAddr, path::Path, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tshell_core::ScanLimits;

fn default_bind() -> SocketAddr {
    "127.0.0.1:8765".parse().expect("static address is valid")
}
fn default_quarantine_dir() -> PathBuf {
    PathBuf::from("../data/quarantine")
}
fn default_rules_file() -> PathBuf {
    PathBuf::from("rules.json")
}
fn default_ui_dir() -> Option<PathBuf> {
    Some(PathBuf::from("../frontend/dist"))
}
fn default_debounce_ms() -> u64 {
    400
}
fn default_burst_window_secs() -> u64 {
    10
}
fn default_burst_threshold() -> usize {
    30
}
fn default_alert_cooldown_secs() -> u64 {
    30
}
fn default_event_capacity() -> usize {
    2_000
}
fn default_reconcile_on_start() -> bool {
    true
}
fn default_reconcile_min_interval_secs() -> u64 {
    60
}
fn default_snapshot_interval_ms() -> u64 {
    1_000
}
fn default_snapshot_timeout_ms() -> u64 {
    5_000
}
fn default_max_snapshot_entries() -> usize {
    100_000
}
fn default_max_changes_per_cycle() -> usize {
    20_000
}
fn default_full_reconcile_interval_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    pub server: ServerConfig,
    pub scanner: ScanLimits,
    pub watcher: WatcherConfig,
    pub paths: PathsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// Optional operator-provided token. If omitted, the server refuses
    /// non-loopback binds and accepts only loopback peers/Host headers.
    pub bearer_token: Option<String>,
    /// Exact CORS origins only. Same-origin UI requests need no entry here.
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_ui_dir")]
    pub ui_dir: Option<PathBuf>,
    #[serde(default = "default_event_capacity")]
    pub event_capacity: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            bearer_token: None,
            allowed_origins: Vec::new(),
            ui_dir: default_ui_dir(),
            event_capacity: default_event_capacity(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatcherConfig {
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    #[serde(default = "default_burst_window_secs")]
    pub ransomware_window_secs: u64,
    #[serde(default = "default_burst_threshold")]
    pub ransomware_file_threshold: usize,
    #[serde(default = "default_alert_cooldown_secs")]
    pub alert_cooldown_secs: u64,
    pub recursive: bool,
    pub max_concurrent_scans: usize,
    /// Interval between portable metadata snapshots. This is implemented with
    /// ordinary filesystem traversal and does not require an OS security/event API.
    #[serde(default = "default_snapshot_interval_ms")]
    pub snapshot_interval_ms: u64,
    /// Monotonic wall-clock budget for one snapshot traversal.
    #[serde(default = "default_snapshot_timeout_ms")]
    pub snapshot_timeout_ms: u64,
    /// Hard cap across files, directories, symlinks, and traversal errors.
    #[serde(default = "default_max_snapshot_entries")]
    pub max_snapshot_entries: usize,
    /// Maximum changed paths retained and classified from one snapshot diff.
    #[serde(default = "default_max_changes_per_cycle")]
    pub max_changes_per_cycle: usize,
    /// Periodic bounded content scan even when metadata snapshots look stable.
    /// This limits the window for same-size changes with restored timestamps.
    #[serde(default = "default_full_reconcile_interval_secs")]
    pub full_reconcile_interval_secs: u64,
    /// Treat agent startup as a coverage gap and rescan the watch roots before
    /// reporting observed protection. Disabling this hides changes that
    /// happened while the agent was stopped.
    #[serde(default = "default_reconcile_on_start")]
    pub reconcile_on_start: bool,
    /// Minimum spacing between reconciliation scans, so repeated event loss
    /// cannot turn into a rescan loop.
    #[serde(default = "default_reconcile_min_interval_secs")]
    pub reconcile_min_interval_secs: u64,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            debounce_ms: default_debounce_ms(),
            ransomware_window_secs: default_burst_window_secs(),
            ransomware_file_threshold: default_burst_threshold(),
            alert_cooldown_secs: default_alert_cooldown_secs(),
            recursive: true,
            max_concurrent_scans: 4,
            snapshot_interval_ms: default_snapshot_interval_ms(),
            snapshot_timeout_ms: default_snapshot_timeout_ms(),
            max_snapshot_entries: default_max_snapshot_entries(),
            max_changes_per_cycle: default_max_changes_per_cycle(),
            full_reconcile_interval_secs: default_full_reconcile_interval_secs(),
            reconcile_on_start: default_reconcile_on_start(),
            reconcile_min_interval_secs: default_reconcile_min_interval_secs(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsConfig {
    #[serde(default = "default_quarantine_dir")]
    pub quarantine_dir: PathBuf,
    #[serde(default = "default_rules_file")]
    pub rules_file: PathBuf,
    pub watch_paths: Vec<PathBuf>,
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            quarantine_dir: default_quarantine_dir(),
            rules_file: default_rules_file(),
            watch_paths: Vec::new(),
        }
    }
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read config {}", path.display()))?;
        let mut config: Self = toml::from_str(&text)
            .with_context(|| format!("invalid TOML config {}", path.display()))?;
        let absolute_config = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let base = absolute_config
            .parent()
            .context("config path has no parent directory")?;
        config.resolve_relative_paths(base);
        config.validate()?;
        Ok(config)
    }

    pub fn defaults_for_path(path: &Path) -> Result<Self> {
        let mut config = Self::default();
        let absolute_config = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let base = absolute_config
            .parent()
            .context("config path has no parent directory")?;
        config.resolve_relative_paths(base);
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.scanner.validate()?;
        if !self.server.bind.ip().is_loopback() {
            bail!(
                "server.bind must be an explicit loopback address; refusing {}",
                self.server.bind
            );
        }
        if let Some(token) = &self.server.bearer_token {
            if token.len() < 32 || token.chars().any(char::is_whitespace) {
                bail!("server.bearer_token must be at least 32 non-whitespace characters");
            }
        }
        if self.server.event_capacity == 0 || self.server.event_capacity > 100_000 {
            bail!("server.event_capacity must be between 1 and 100,000");
        }
        for origin in &self.server.allowed_origins {
            if origin == "*" || (!origin.starts_with("http://") && !origin.starts_with("https://"))
            {
                bail!("CORS origin must be an exact http(s) origin, never '*': {origin}");
            }
            if origin.ends_with('/') || origin.contains('@') {
                bail!("CORS origin must not contain credentials or a trailing slash: {origin}");
            }
            let authority = origin
                .split_once("://")
                .map(|(_, authority)| authority)
                .unwrap_or_default();
            if authority.is_empty()
                || authority.contains('/')
                || authority.contains('?')
                || authority.contains('#')
            {
                bail!("CORS origin must not contain a path, query, or fragment: {origin}");
            }
        }
        if !(50..=10_000).contains(&self.watcher.debounce_ms) {
            bail!("watcher.debounce_ms must be between 50 and 10,000");
        }
        if !(1..=300).contains(&self.watcher.ransomware_window_secs) {
            bail!("watcher.ransomware_window_secs must be between 1 and 300");
        }
        if !(2..=100_000).contains(&self.watcher.ransomware_file_threshold) {
            bail!("watcher.ransomware_file_threshold must be between 2 and 100,000");
        }
        if !(1..=3_600).contains(&self.watcher.alert_cooldown_secs) {
            bail!("watcher.alert_cooldown_secs must be between 1 and 3,600");
        }
        if !(1..=32).contains(&self.watcher.max_concurrent_scans) {
            bail!("watcher.max_concurrent_scans must be between 1 and 32");
        }
        if !(100..=60_000).contains(&self.watcher.snapshot_interval_ms) {
            bail!("watcher.snapshot_interval_ms must be between 100 and 60,000");
        }
        if !(100..=60_000).contains(&self.watcher.snapshot_timeout_ms) {
            bail!("watcher.snapshot_timeout_ms must be between 100 and 60,000");
        }
        if !(1..=1_000_000).contains(&self.watcher.max_snapshot_entries) {
            bail!("watcher.max_snapshot_entries must be between 1 and 1,000,000");
        }
        if !(2..=100_000).contains(&self.watcher.max_changes_per_cycle) {
            bail!("watcher.max_changes_per_cycle must be between 2 and 100,000");
        }
        if self.watcher.max_changes_per_cycle < self.watcher.ransomware_file_threshold {
            bail!("watcher.max_changes_per_cycle must be at least ransomware_file_threshold");
        }
        if !(30..=86_400).contains(&self.watcher.full_reconcile_interval_secs) {
            bail!("watcher.full_reconcile_interval_secs must be between 30 and 86,400");
        }
        if !(5..=3_600).contains(&self.watcher.reconcile_min_interval_secs) {
            bail!("watcher.reconcile_min_interval_secs must be between 5 and 3,600");
        }
        Ok(())
    }

    fn resolve_relative_paths(&mut self, base: &Path) {
        self.paths.quarantine_dir = resolve(base, &self.paths.quarantine_dir);
        self.paths.rules_file = resolve(base, &self.paths.rules_file);
        self.paths.watch_paths = self
            .paths
            .watch_paths
            .iter()
            .map(|path| resolve(base, path))
            .collect();
        self.server.ui_dir = self.server.ui_dir.as_ref().map(|path| resolve(base, path));
    }
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_public_bind_and_weak_token() {
        let mut config = AgentConfig::default();
        config.server.bind = "0.0.0.0:8765".parse().unwrap();
        assert!(config.validate().is_err());

        config.server.bind = default_bind();
        config.server.bearer_token = Some("short".to_owned());
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_wildcard_cors() {
        let mut config = AgentConfig::default();
        config.server.allowed_origins.push("*".to_owned());
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_unbounded_or_detection_weakening_snapshot_limits() {
        let mut config = AgentConfig::default();
        config.watcher.max_snapshot_entries = usize::MAX;
        assert!(config.validate().is_err());

        let mut config = AgentConfig::default();
        config.watcher.ransomware_file_threshold = 100;
        config.watcher.max_changes_per_cycle = 99;
        assert!(config.validate().is_err());

        let mut config = AgentConfig::default();
        config.watcher.snapshot_timeout_ms = u64::MAX;
        assert!(config.validate().is_err());
    }
}

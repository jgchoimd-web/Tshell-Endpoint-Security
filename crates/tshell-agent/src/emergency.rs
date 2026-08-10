//! Emergency lockdown and reset.
//!
//! # What lockdown actually does, and what it does not
//!
//! Engaging lockdown closes the agent's only listening surface, stops
//! observation, and makes every later `serve` refuse to start until an operator
//! clears it. That is the whole of it.
//!
//! It does **not** disconnect the machine from any network. The agent binds
//! loopback only, so it never had a network surface to sever, and no user-space
//! process can honestly claim to air-gap a host. Calling this an "air gap"
//! would describe a property the software does not have. What it does provide
//! is a hard, operator-controlled off switch for the agent itself: after an
//! incident, one command guarantees the local API is closed and stays closed
//! across restarts, including service restarts a scheduler might trigger.
//!
//! The marker is a plain file in the agent's already-private state directory.
//! It is deliberately not held only in memory: an emergency stop that a process
//! restart silently undoes is not an emergency stop.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// File name of the lockdown marker inside the state directory.
const LOCKDOWN_FILE: &str = "lockdown.json";
/// Reasons are operator-supplied and echoed back in status output, so they are
/// bounded like any other untrusted string.
const MAX_REASON_BYTES: usize = 512;

#[derive(Debug, Error)]
pub enum EmergencyError {
    #[error("emergency state I/O failure: {0}")]
    Io(#[from] io::Error),
    #[error("invalid lockdown marker: {0}")]
    Marker(#[from] serde_json::Error),
    #[error("the agent is already locked down (engaged {engaged_at})")]
    AlreadyEngaged { engaged_at: DateTime<Utc> },
    #[error("the agent is not locked down")]
    NotEngaged,
    #[error("reason must be at most {MAX_REASON_BYTES} bytes")]
    ReasonTooLong,
}

/// Recorded when lockdown is engaged, so the reason survives a restart and
/// appears in status output rather than living only in an operator's memory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockdownState {
    pub engaged_at: DateTime<Utc>,
    pub reason: String,
    /// Free-form label for who or what engaged it, for the audit trail.
    #[serde(default)]
    pub engaged_by: Option<String>,
}

/// Owns the agent's emergency state directory.
#[derive(Debug, Clone)]
pub struct EmergencyControl {
    state_dir: PathBuf,
}

impl EmergencyControl {
    /// The state directory is the quarantine store root, which the quarantine
    /// manager already creates with private permissions.
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            state_dir: state_dir.as_ref().to_path_buf(),
        }
    }

    pub fn marker_path(&self) -> PathBuf {
        self.state_dir.join(LOCKDOWN_FILE)
    }

    /// Read the current lockdown state.
    ///
    /// A marker that exists but cannot be parsed is treated as *engaged*. The
    /// safe reading of a damaged emergency stop is that it is still on;
    /// resuming protection because a file was corrupt would be exactly backwards.
    pub fn state(&self) -> Result<Option<LockdownState>, EmergencyError> {
        let path = self.marker_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        match serde_json::from_slice(&bytes) {
            Ok(state) => Ok(Some(state)),
            Err(_) => Ok(Some(LockdownState {
                engaged_at: DateTime::<Utc>::UNIX_EPOCH,
                reason: "lockdown marker is unreadable; treating the agent as locked down"
                    .to_owned(),
                engaged_by: None,
            })),
        }
    }

    pub fn is_engaged(&self) -> bool {
        // An I/O error here must not read as "unlocked" either.
        !matches!(self.state(), Ok(None))
    }

    pub fn engage(
        &self,
        reason: &str,
        engaged_by: Option<String>,
    ) -> Result<LockdownState, EmergencyError> {
        if reason.len() > MAX_REASON_BYTES {
            return Err(EmergencyError::ReasonTooLong);
        }
        if let Some(existing) = self.state()? {
            return Err(EmergencyError::AlreadyEngaged {
                engaged_at: existing.engaged_at,
            });
        }
        let state = LockdownState {
            engaged_at: Utc::now(),
            reason: reason.to_owned(),
            engaged_by,
        };
        fs::create_dir_all(&self.state_dir)?;
        write_private_json(&self.marker_path(), &state)?;
        Ok(state)
    }

    pub fn clear(&self) -> Result<LockdownState, EmergencyError> {
        let Some(state) = self.state()? else {
            return Err(EmergencyError::NotEngaged);
        };
        fs::remove_file(self.marker_path())?;
        Ok(state)
    }
}

/// What a reset is permitted to remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetScope {
    /// Also destroy quarantined objects and their metadata. Always an explicit
    /// operator choice; nothing sets this automatically.
    pub purge_quarantine: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ResetReport {
    pub lockdown_cleared: bool,
    pub quarantine_entries_removed: usize,
    pub quarantine_objects_removed: usize,
    /// Paths deliberately left in place, so the operator can see what a reset
    /// did *not* touch rather than having to infer it.
    pub preserved: Vec<String>,
}

/// Return the agent to a clean runtime state.
///
/// Quarantined files are user data that the agent took custody of. A reset
/// therefore preserves them unless `purge_quarantine` is explicitly set, and it
/// never touches the operator's configuration or rules at all.
pub fn reset(
    control: &EmergencyControl,
    quarantine_root: &Path,
    scope: ResetScope,
) -> Result<ResetReport, EmergencyError> {
    let mut report = ResetReport {
        lockdown_cleared: control.clear().is_ok(),
        ..ResetReport::default()
    };

    if scope.purge_quarantine {
        report.quarantine_entries_removed = remove_dir_entries(&quarantine_root.join("metadata"))?;
        report.quarantine_objects_removed =
            remove_dir_entries(&quarantine_root.join("objects").join("sha256"))?;
    } else {
        report
            .preserved
            .push(quarantine_root.join("metadata").display().to_string());
        report
            .preserved
            .push(quarantine_root.join("objects").display().to_string());
    }
    Ok(report)
}

/// Remove regular files one directory level deep, counting what went.
/// Symlinks are never followed and never removed through.
fn remove_dir_entries(directory: &Path) -> Result<usize, EmergencyError> {
    let mut removed = 0usize;
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_file() {
            fs::remove_file(entry.path())?;
            removed += 1;
        } else if file_type.is_dir() {
            removed += remove_dir_entries(&entry.path())?;
            let _ = fs::remove_dir(entry.path());
        }
    }
    Ok(removed)
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<(), EmergencyError> {
    let mut file = fs::File::create(path)?;
    set_private_permissions(&file)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(file: &fs::File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_permissions(_file: &fs::File) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn lockdown_survives_a_restart_and_refuses_double_engage() {
        let temp = tempdir().unwrap();
        let control = EmergencyControl::new(temp.path());
        assert!(!control.is_engaged());

        let engaged = control
            .engage("suspected compromise", Some("operator".to_owned()))
            .unwrap();
        assert_eq!(engaged.reason, "suspected compromise");

        // A fresh handle models the next process start: the stop must persist,
        // because an emergency stop a restart undoes is not one.
        let reopened = EmergencyControl::new(temp.path());
        assert!(reopened.is_engaged());
        assert_eq!(reopened.state().unwrap().unwrap().reason, engaged.reason);

        assert!(matches!(
            reopened.engage("again", None),
            Err(EmergencyError::AlreadyEngaged { .. })
        ));

        reopened.clear().unwrap();
        assert!(!reopened.is_engaged());
        assert!(matches!(reopened.clear(), Err(EmergencyError::NotEngaged)));
    }

    #[test]
    fn an_unreadable_marker_still_counts_as_locked_down() {
        let temp = tempdir().unwrap();
        let control = EmergencyControl::new(temp.path());
        fs::write(control.marker_path(), b"{ not valid json").unwrap();

        assert!(
            control.is_engaged(),
            "a damaged marker must fail closed, not resume protection"
        );
        assert!(
            control
                .state()
                .unwrap()
                .unwrap()
                .reason
                .contains("unreadable")
        );
    }

    #[test]
    fn reset_preserves_quarantined_data_unless_purge_is_requested() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("quarantine");
        let metadata = root.join("metadata");
        let objects = root.join("objects").join("sha256").join("ab");
        fs::create_dir_all(&metadata).unwrap();
        fs::create_dir_all(&objects).unwrap();
        fs::write(metadata.join("entry.json"), b"{}").unwrap();
        fs::write(objects.join("ab00.blob"), b"payload").unwrap();

        let control = EmergencyControl::new(temp.path());
        control.engage("incident", None).unwrap();

        let report = reset(
            &control,
            &root,
            ResetScope {
                purge_quarantine: false,
            },
        )
        .unwrap();
        assert!(report.lockdown_cleared);
        assert_eq!(report.quarantine_entries_removed, 0);
        assert!(!report.preserved.is_empty());
        assert!(
            metadata.join("entry.json").exists(),
            "a plain reset must never destroy quarantined user data"
        );
        assert!(objects.join("ab00.blob").exists());

        let report = reset(
            &control,
            &root,
            ResetScope {
                purge_quarantine: true,
            },
        )
        .unwrap();
        assert_eq!(report.quarantine_entries_removed, 1);
        assert_eq!(report.quarantine_objects_removed, 1);
        assert!(!metadata.join("entry.json").exists());
        assert!(!objects.join("ab00.blob").exists());
    }
}

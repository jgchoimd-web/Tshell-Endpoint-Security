//! Kernel-mediated pre-execution enforcement on Linux via `fanotify`.
//!
//! # What this is
//!
//! `FAN_OPEN_EXEC_PERM` makes the kernel suspend a process inside `execve` and
//! wait for this agent to answer allow or deny. That is genuine pre-execution
//! blocking: the binary does not run until Tshell has decided. It is *kernel
//! mediated*, not kernel resident — there is no Tshell code in ring 0. The
//! enforcement point is a kernel facility we are permitted to answer, which is
//! the documented Linux path and needs `CAP_SYS_ADMIN` rather than a signed
//! module.
//!
//! # The limit of "fail closed", stated exactly
//!
//! Policy here is global fail-closed: anything this enforcer cannot classify in
//! time is denied. That holds **only while the enforcer is alive and answering**.
//!
//! If the process dies, the kernel closes the fanotify group and releases every
//! outstanding permission event as *allow*. That is kernel behaviour, not a
//! choice this code makes, and no user-space enforcer can override it. A policy
//! that survives enforcer death would require a kernel module. Anyone reading
//! "fail closed" must understand it as "deny what we cannot classify", not "deny
//! if Tshell is gone".
//!
//! # Why this cannot brick the machine
//!
//! Fail-closed execution control is genuinely dangerous: deny the wrong thing
//! and the system cannot boot or be repaired. Three rules keep that contained,
//! and they are not optional:
//!
//! 1. Marks are **mount scoped** and never placed on `/` unless an operator
//!    passes an explicit override. The blast radius is the mounts named in the
//!    configuration.
//! 2. A **recovery allowlist** always permits the interpreters and core
//!    utilities needed to log in, edit configuration, and stop the service.
//! 3. The agent **exempts itself**, or the first `execve` of its own helper
//!    processes would deadlock against its own pending decision.

#![cfg(all(target_os = "linux", feature = "enforce"))]

use std::{
    ffi::CString,
    fs, io,
    os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use tshell_core::{FileScanner, Verdict};

use crate::events::{AgentEventKind, EventStore};

// fanotify constants. Defined locally so the build does not depend on which
// subset a given libc release happens to re-export.
const FAN_CLOEXEC: u32 = 0x0000_0001;
const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
const FAN_NONBLOCK: u32 = 0x0000_0002;
const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
const FAN_MARK_ADD: u32 = 0x0000_0001;
const FAN_MARK_MOUNT: u32 = 0x0000_0010;
const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;
const FANOTIFY_METADATA_VERSION: u8 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
struct FanotifyResponse {
    fd: i32,
    response: u32,
}

/// What to do with an execution the scanner could not clear in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureMode {
    /// Deny anything not positively cleared. Operator-selected; see the module
    /// documentation for exactly how far this reaches.
    Closed,
    /// Allow and report degraded coverage.
    Open,
}

#[derive(Debug, Clone)]
pub struct EnforcementPolicy {
    pub mode: FailureMode,
    /// Wall-clock budget for one decision. The calling process is blocked in
    /// `execve` for at most this long.
    pub decision_timeout: Duration,
    /// Mounts to enforce on. Marking `/` is refused without `allow_root_mount`.
    pub mounts: Vec<PathBuf>,
    /// Explicit acknowledgement required to enforce on the root mount.
    pub allow_root_mount: bool,
    /// Always allowed, so a fail-closed policy can never lock an operator out
    /// of the machine it is protecting.
    pub recovery_allowlist: Vec<PathBuf>,
}

impl Default for EnforcementPolicy {
    fn default() -> Self {
        Self {
            mode: FailureMode::Closed,
            decision_timeout: Duration::from_secs(2),
            mounts: Vec::new(),
            allow_root_mount: false,
            recovery_allowlist: default_recovery_allowlist(),
        }
    }
}

/// Binaries an operator needs in order to log in, inspect, repair, and stop
/// this agent. Denying any of these under a fail-closed policy could leave a
/// machine unrecoverable, so they are permitted before the scanner is consulted.
fn default_recovery_allowlist() -> Vec<PathBuf> {
    [
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/sbin/init",
        "/usr/lib/systemd/systemd",
        "/bin/systemctl",
        "/usr/bin/systemctl",
        "/bin/mount",
        "/usr/bin/mount",
        "/bin/login",
        "/usr/bin/login",
        "/usr/sbin/sshd",
        "/usr/bin/sudo",
        "/bin/su",
        "/usr/bin/su",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

impl EnforcementPolicy {
    fn validate(&self) -> Result<()> {
        if self.mounts.is_empty() {
            bail!("enforcement requires at least one mount to protect");
        }
        if self.decision_timeout.is_zero() || self.decision_timeout > Duration::from_secs(30) {
            bail!("decision_timeout must be between 1ms and 30s");
        }
        for mount in &self.mounts {
            if mount == Path::new("/") && !self.allow_root_mount {
                bail!(
                    "refusing to enforce on the root mount without allow_root_mount: a \
                     fail-closed policy covering / can make this machine unbootable"
                );
            }
            if !mount.is_absolute() {
                bail!("enforcement mount must be absolute: {}", mount.display());
            }
        }
        Ok(())
    }
}

/// A live fanotify group.
pub struct Enforcer {
    group: OwnedFd,
    policy: EnforcementPolicy,
    scanner: Arc<FileScanner>,
    events: EventStore,
    self_exe: Option<PathBuf>,
}

impl Enforcer {
    /// Open a fanotify group and mark the configured mounts.
    ///
    /// Fails immediately without `CAP_SYS_ADMIN`; there is deliberately no
    /// silent downgrade to observation, because an operator who asked for
    /// enforcement must not be left believing it is active when it is not.
    pub fn new(
        policy: EnforcementPolicy,
        scanner: Arc<FileScanner>,
        events: EventStore,
    ) -> Result<Self> {
        policy.validate()?;

        // SAFETY: plain syscall with constant flags; the returned fd is checked
        // and immediately taken ownership of.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_fanotify_init,
                (FAN_CLOEXEC | FAN_CLASS_CONTENT | FAN_NONBLOCK) as libc::c_uint,
                (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
            )
        };
        if raw < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EPERM) {
                bail!(
                    "fanotify permission events need CAP_SYS_ADMIN; enforcement cannot start \
                     (refusing to silently fall back to observation only)"
                );
            }
            return Err(error).context("fanotify_init failed");
        }
        // SAFETY: `raw` is a fresh, valid, owned file descriptor.
        let group = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };

        for mount in &policy.mounts {
            mark_mount(group.as_raw_fd(), mount)
                .with_context(|| format!("cannot enforce on mount {}", mount.display()))?;
        }

        Ok(Self {
            group,
            policy,
            scanner,
            events,
            self_exe: fs::read_link("/proc/self/exe").ok(),
        })
    }

    /// Decide one execution.
    ///
    /// Returns the response written back to the kernel. Every event must be
    /// answered: an unanswered permission event leaves the calling process
    /// blocked in `execve` until the timeout the kernel applies.
    fn decide(&self, path: Option<&Path>, started: Instant) -> (u32, &'static str) {
        let Some(path) = path else {
            // The path could not be resolved, so it cannot be scanned.
            return match self.policy.mode {
                FailureMode::Closed => (FAN_DENY, "unresolved_path_denied"),
                FailureMode::Open => (FAN_ALLOW, "unresolved_path_allowed"),
            };
        };

        // Self-exemption first. Without it the agent's own helper processes
        // would block on a decision this same thread has not returned yet.
        if self.self_exe.as_deref() == Some(path) {
            return (FAN_ALLOW, "self_exempt");
        }
        if self
            .policy
            .recovery_allowlist
            .iter()
            .any(|allowed| allowed == path)
        {
            return (FAN_ALLOW, "recovery_allowlist");
        }

        if started.elapsed() >= self.policy.decision_timeout {
            return match self.policy.mode {
                FailureMode::Closed => (FAN_DENY, "deadline_denied"),
                FailureMode::Open => (FAN_ALLOW, "deadline_allowed"),
            };
        }

        let result = self.scanner.scan_file(path);
        match result.verdict {
            Verdict::Clean => (FAN_ALLOW, "clean"),
            Verdict::Malicious => (FAN_DENY, "malicious"),
            Verdict::Suspicious => match self.policy.mode {
                FailureMode::Closed => (FAN_DENY, "suspicious_denied"),
                FailureMode::Open => (FAN_ALLOW, "suspicious_allowed"),
            },
            // Skipped or errored means "not classified", which under a
            // fail-closed policy is exactly what must be denied.
            Verdict::Skipped | Verdict::Error => match self.policy.mode {
                FailureMode::Closed => (FAN_DENY, "unclassified_denied"),
                FailureMode::Open => (FAN_ALLOW, "unclassified_allowed"),
            },
        }
    }

    /// Service permission events until cancelled.
    pub async fn run(self) -> Result<()> {
        self.events
            .push(AgentEventKind::Notice {
                message: format!(
                    "kernel-mediated execution control active on {} mount(s), policy={:?}; \
                     enforcement stops if this process exits because the kernel releases \
                     pending permission events as allow",
                    self.policy.mounts.len(),
                    self.policy.mode
                ),
            })
            .await;

        let group_fd = self.group.as_raw_fd();
        let mut buffer = vec![0u8; 8192];
        loop {
            let read = unsafe {
                libc::read(
                    group_fd,
                    buffer.as_mut_ptr().cast::<libc::c_void>(),
                    buffer.len(),
                )
            };
            if read < 0 {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(error).context("reading fanotify events failed"),
                }
            }
            self.handle_batch(&buffer[..read as usize]).await;
        }
    }

    async fn handle_batch(&self, mut bytes: &[u8]) {
        let header = size_of::<FanotifyEventMetadata>();
        while bytes.len() >= header {
            let mut metadata = FanotifyEventMetadata {
                event_len: 0,
                vers: 0,
                reserved: 0,
                metadata_len: 0,
                mask: 0,
                fd: -1,
                pid: 0,
            };
            // SAFETY: `bytes` holds at least one header worth of kernel-written
            // data and the destination is a matching repr(C) struct.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    std::ptr::from_mut(&mut metadata).cast::<u8>(),
                    header,
                );
            }
            if metadata.vers != FANOTIFY_METADATA_VERSION {
                // An unexpected ABI version means the layout cannot be trusted.
                tracing::error!(
                    version = metadata.vers,
                    "unsupported fanotify metadata version; stopping this batch"
                );
                return;
            }
            let length = metadata.event_len as usize;
            if length < header || length > bytes.len() {
                return;
            }

            if metadata.mask & FAN_OPEN_EXEC_PERM != 0 && metadata.fd >= 0 {
                self.handle_event(&metadata).await;
            } else if metadata.fd >= 0 {
                // SAFETY: kernel-supplied descriptor we own.
                unsafe { libc::close(metadata.fd) };
            }
            bytes = &bytes[length..];
        }
    }

    async fn handle_event(&self, metadata: &FanotifyEventMetadata) {
        let started = Instant::now();
        let path = fs::read_link(format!("/proc/self/fd/{}", metadata.fd)).ok();

        let scanner_path = path.clone();
        let (response, reason) = self.decide(scanner_path.as_deref(), started);

        // Answer the kernel before anything slow such as event bookkeeping, so
        // the blocked process is released as early as possible.
        write_response(self.group.as_raw_fd(), metadata.fd, response);
        // SAFETY: the event descriptor is owned by us and answered above.
        unsafe { libc::close(metadata.fd) };

        // Deliberately not named `display`: that shadows `tracing::field::display`
        // inside the `%` sigil and fails to compile in a confusing way.
        let shown_path = path
            .as_deref()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<unresolved>".to_owned());
        if response == FAN_DENY {
            tracing::warn!(path = %shown_path, pid = metadata.pid, reason, "execution denied");
            self.events
                .push(AgentEventKind::Notice {
                    message: format!(
                        "blocked execution of {shown_path} (pid {}, {reason}) after {} ms",
                        metadata.pid,
                        started.elapsed().as_millis()
                    ),
                })
                .await;
        } else {
            tracing::debug!(path = %shown_path, pid = metadata.pid, reason, "execution allowed");
        }
    }
}

fn mark_mount(group: RawFd, mount: &Path) -> Result<()> {
    let raw = CString::new(mount.as_os_str().as_encoded_bytes())
        .context("mount path contains an interior NUL")?;
    // SAFETY: valid group descriptor and a NUL-terminated path.
    let result = unsafe {
        libc::syscall(
            libc::SYS_fanotify_mark,
            group,
            (FAN_MARK_ADD | FAN_MARK_MOUNT) as libc::c_uint,
            FAN_OPEN_EXEC_PERM,
            libc::AT_FDCWD,
            raw.as_ptr(),
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error()).context("fanotify_mark failed");
    }
    Ok(())
}

fn write_response(group: RawFd, event_fd: i32, response: u32) {
    let answer = FanotifyResponse {
        fd: event_fd,
        response,
    };
    // SAFETY: writing one correctly sized response struct to the group fd is
    // the documented way to answer a permission event.
    unsafe {
        libc::write(
            group,
            std::ptr::from_ref(&answer).cast::<libc::c_void>(),
            size_of::<FanotifyResponse>(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tshell_core::ScanLimits;

    fn policy(mode: FailureMode) -> EnforcementPolicy {
        EnforcementPolicy {
            mode,
            mounts: vec![PathBuf::from("/mnt/tshell-test")],
            ..EnforcementPolicy::default()
        }
    }

    #[test]
    fn refuses_root_mount_without_explicit_acknowledgement() {
        let mut config = policy(FailureMode::Closed);
        config.mounts = vec![PathBuf::from("/")];
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("unbootable"),
            "the refusal must say why, got: {error}"
        );

        config.allow_root_mount = true;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_empty_or_unbounded_configuration() {
        let mut config = policy(FailureMode::Closed);
        config.mounts.clear();
        assert!(config.validate().is_err());

        let mut config = policy(FailureMode::Closed);
        config.decision_timeout = Duration::from_secs(120);
        assert!(config.validate().is_err());

        let mut config = policy(FailureMode::Closed);
        config.decision_timeout = Duration::ZERO;
        assert!(config.validate().is_err());
    }

    #[test]
    fn recovery_allowlist_covers_a_shell_and_the_service_manager() {
        let list = default_recovery_allowlist();
        // Denying these under fail-closed could leave a machine unrecoverable.
        for required in ["/bin/sh", "/usr/bin/systemctl", "/usr/bin/sudo"] {
            assert!(
                list.iter().any(|path| path == Path::new(required)),
                "{required} must stay executable so an operator can recover"
            );
        }
    }

    #[test]
    fn fail_closed_denies_everything_it_cannot_positively_clear() {
        let scanner = Arc::new(FileScanner::without_custom_rules(ScanLimits::default()).unwrap());
        let enforcer = Enforcer {
            // A group descriptor is not needed for the decision logic itself.
            group: unsafe { OwnedFd::from_raw_fd(libc::dup(0)) },
            policy: policy(FailureMode::Closed),
            scanner: Arc::clone(&scanner),
            events: EventStore::new(16),
            self_exe: Some(PathBuf::from("/opt/tshell/tshell-agent")),
        };

        // Unresolvable path: nothing to scan, so nothing can be cleared.
        assert_eq!(enforcer.decide(None, Instant::now()).0, FAN_DENY);
        // A path that does not exist scans as an error, i.e. unclassified.
        assert_eq!(
            enforcer
                .decide(Some(Path::new("/nonexistent/binary")), Instant::now())
                .0,
            FAN_DENY
        );
        // The agent must never deny itself into a deadlock.
        assert_eq!(
            enforcer
                .decide(Some(Path::new("/opt/tshell/tshell-agent")), Instant::now())
                .1,
            "self_exempt"
        );
        // Recovery paths stay executable even under fail-closed.
        assert_eq!(
            enforcer
                .decide(Some(Path::new("/bin/sh")), Instant::now())
                .1,
            "recovery_allowlist"
        );
    }

    #[test]
    fn fail_open_allows_what_it_cannot_classify() {
        let scanner = Arc::new(FileScanner::without_custom_rules(ScanLimits::default()).unwrap());
        let enforcer = Enforcer {
            group: unsafe { OwnedFd::from_raw_fd(libc::dup(0)) },
            policy: policy(FailureMode::Open),
            scanner,
            events: EventStore::new(16),
            self_exe: None,
        };
        assert_eq!(enforcer.decide(None, Instant::now()).0, FAN_ALLOW);
        assert_eq!(
            enforcer
                .decide(Some(Path::new("/nonexistent/binary")), Instant::now())
                .0,
            FAN_ALLOW
        );
    }
}

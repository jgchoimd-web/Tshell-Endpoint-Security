# Linux protection and deployment

## Current portable protection

The current `tshell-agent` uses a user-space filesystem watcher and the shared
scanner. It provides on-demand scans and post-observation scanning of configured
paths. It is not a pre-execution gate: a process can open or execute a file
before the next snapshot is classified. Short-lived files created and deleted
between snapshots, mount namespaces, unreadable or unsupported filesystems, and
a stopped agent can create coverage gaps.

Malware verdicts come from the bundled Rust scanner and locally installed
rules. Hash matching, exact EICAR test detection, static file-format and script
heuristics, and custom rules run inside Tshell. The portable package does not
load fanotify permission groups, eBPF programs, or BPF LSM policy, and it does
not query them for a verdict. It necessarily uses ordinary Linux file I/O and
metadata syscalls plus the cross-platform watcher's periodic snapshot/diff loop
to obtain bytes and detect changes. Those kernel facilities provide inputs, not
malware judgments; access errors or changes entirely between snapshots still
degrade coverage.

The example unit in [`packaging/linux`](../../packaging/linux/) runs the agent as
the dedicated `tshell` account with only `CAP_DAC_READ_SEARCH`. It can read and
scan protected paths but cannot alter arbitrary source directories. The service
mount namespace is read-only except for `/var/lib/tshell` and `/run/tshell`, so
copying evidence into the private quarantine is possible while removal or rename
of the original file is deliberately not guaranteed. An administrator may add
carefully scoped `ReadWritePaths=` entries in a systemd drop-in for configured
watch roots, but doing so expands the damage possible after an agent compromise.

Do not add `CAP_SYS_ADMIN` to this portable service. An optional production
fanotify/eBPF adapter should be a small, separately reviewed privileged
component with a narrow IPC boundary to the same Tshell scanner.

## Optional production event and enforcement adapters

These facilities are not external verdict engines and are not included in the
portable package. If kernel-backed file enforcement is implemented, fanotify
would transport permission events to the Tshell classifier and enforce its
response. Use two privileged groups:

1. `FAN_CLASS_CONTENT` with `FAN_OPEN_EXEC_PERM`, and selectively
   `FAN_OPEN_PERM` or `FAN_ACCESS_PERM`, for synchronous allow/deny decisions.
2. `FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME` for create, delete, move, rename,
   and reconciliation metadata.

The split is required because `FAN_REPORT_FID` cannot be combined with
`FAN_CLASS_CONTENT` or `FAN_CLASS_PRE_CONTENT`. Permission decisions and
filesystem or mount marks require `CAP_SYS_ADMIN`, `CONFIG_FANOTIFY`, and
`CONFIG_FANOTIFY_ACCESS_PERMISSIONS`. Closing the fanotify group automatically
allows outstanding permission requests, and queue overflow loses events, so
the product must report degraded protection and schedule a reconciliation scan.
Fanotify also does not report remote changes on network filesystems or accesses
and modifications caused by `mmap`, `msync`, and `munmap`.

Use libbpf CO-RE for process and network telemetry. Where the deployed kernel
supports BPF LSM, a GPL-compatible BPF LSM program may enforce selected Tshell
policy at LSM hooks, but malware classification remains in the Tshell engine.
Tracepoints and kprobe attachment locations are not stable ABI, so the installer
must feature-probe and the agent must verify every load and attach. Run
unsupported systems in an explicit `degraded` or `audit-only` mode rather than
claiming full protection.

Relevant official documentation:

- [fanotify overview and limitations](https://man7.org/linux/man-pages/man7/fanotify.7.html)
- [fanotify initialization and privilege rules](https://man7.org/linux/man-pages/man2/fanotify_init.2.html)
- [fanotify marks and permission events](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html)
- [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [libbpf and CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)
- [BPF LSM programs](https://docs.kernel.org/bpf/prog_lsm.html)
- [BPF ABI limitations](https://docs.kernel.org/bpf/bpf_design_QA.html)
- [BPF licensing](https://docs.kernel.org/bpf/bpf_licensing.html)

## Packaging example

Install the release binary and a reviewed configuration before enabling the
unit. The configuration should set its quarantine directory to
`/var/lib/tshell/quarantine` and use only absolute service paths. Install the
built dashboard as root-owned, read-only static files under
`/usr/share/tshell/ui`. A service configuration should include values like:

```toml
[paths]
quarantine_dir = "/var/lib/tshell/quarantine"
rules_file = "/etc/tshell/rules.json"

[server]
ui_dir = "/usr/share/tshell/ui"
# Deliberately invalid: replace with a unique random value of at least 32
# non-whitespace characters before starting the non-interactive service.
bearer_token = "REPLACE_ME"
```

The non-interactive `serve` command refuses to start without a bearer token of
at least 32 non-whitespace characters. Generate a different cryptographically
random token for every endpoint; do not ship a shared example token. The
root-owned, `tshell`-readable `0640` configuration protects that secret from
other local accounts.

```sh
sudo install -D -o root -g root -m 0755 tshell-agent \
  /usr/libexec/tshell/tshell-agent
sudo install -D -o root -g root -m 0640 tshell.toml \
  /etc/tshell/tshell.toml
sudo install -D -o root -g root -m 0640 rules.json \
  /etc/tshell/rules.json
sudo install -d -o root -g root -m 0555 /usr/share/tshell/ui
# Copy packaged frontend/dist contents without symlinks, then keep directories
# mode 0555 and regular files mode 0444.
sudo install -D -o root -g root -m 0644 \
  packaging/linux/tshell-agent.sysusers \
  /usr/lib/sysusers.d/tshell-agent.conf
sudo install -D -o root -g root -m 0644 \
  packaging/linux/tshell-agent.tmpfiles \
  /usr/lib/tmpfiles.d/tshell-agent.conf
sudo install -D -o root -g root -m 0644 \
  packaging/linux/tshell-agent.service \
  /usr/lib/systemd/system/tshell-agent.service

sudo systemd-sysusers /usr/lib/sysusers.d/tshell-agent.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/tshell-agent.conf
sudo chown root:tshell \
  /etc/tshell/tshell.toml \
  /etc/tshell/rules.json
sudo systemctl daemon-reload
sudo systemctl enable --now tshell-agent.service

# `Type=simple` means systemd reports success as soon as the process is forked,
# so verify the unit is still running before believing the endpoint is covered.
sleep 3
sudo systemctl is-active --quiet tshell-agent.service || {
  echo 'tshell-agent is NOT running; this endpoint is not protected' >&2
  sudo journalctl -u tshell-agent.service -n 50 --no-pager
  exit 1
}
```

There is no Linux installer script to pre-validate the configuration, so check
it yourself before enabling the unit. The most common failure is leaving
`bearer_token = "REPLACE_ME"` in place: `serve` is non-interactive under systemd
and deliberately exits rather than invent an ephemeral secret, which produces a
unit that starts, fails, retries five times, and then stays dead. The Windows
and macOS installers refuse this configuration up front; on Linux the
`is-active` check above is what catches it.

Inspect `systemctl status tshell-agent.service` and the agent health endpoint
before treating the endpoint as protected. Note that a healthy agent reports
`degraded` until its first reconciliation scan finishes, because changes made
while the agent was stopped have not been classified yet.

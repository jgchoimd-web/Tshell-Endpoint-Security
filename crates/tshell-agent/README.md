# tshell-agent

`tshell-agent` is the portable user-space backend for the Tshell MVP. It runs
on Windows, Linux, and macOS and provides bounded static scanning, debounced
periodic bounded filesystem snapshots, an explainable ransomware-burst
warning, and reversible content-addressed quarantine.

It is **audit-only**: it does not install a kernel sensor, intercept process
execution, or claim complete malware prevention.

The watcher is implemented by Tshell itself with portable filesystem
traversal, metadata snapshots, and diffing. It does not depend on Defender or
another vendor AV, cloud verdicts, AMSI, XProtect, macOS EndpointSecurity,
Linux fanotify/eBPF, or an OS security-event API. Snapshot traversal and change
queues are bounded and cancellable. Metadata-only diffs can miss a same-size
rewrite whose timestamps are restored, so a bounded full-content
reconciliation runs periodically (five minutes by default). Changes can remain
undetected until the next snapshot or reconciliation interval.

```text
tshell-agent --config config/tshell.toml serve --ui-dir frontend/dist
tshell-agent --config config/tshell.toml scan PATH --quarantine
tshell-agent --config config/tshell.toml watch PATH...
tshell-agent --config config/tshell.toml quarantine list
tshell-agent --config config/tshell.toml quarantine restore UUID
```

The API binds to `127.0.0.1:8765` by default and refuses non-loopback binds.
Every `/api` request also requires a bearer token. If no token is configured,
an interactive agent generates an ephemeral token and prints a one-time UI URL
whose fragment contains it. Non-interactive services refuse to start until a
token is supplied in a service-only config file (mode 0600 or a restrictive
Windows ACL). The SPA should remove the fragment from browser history after
reading it and send the value only as `Authorization: Bearer ...`.

Quarantine objects are stored under `paths.quarantine_dir` as a header plus a
reversibly neutralized payload, never as directly executable original bytes.
Metadata records the original path, SHA-256, timestamps, and detection summary.
Restore revalidates SHA-256 and does not overwrite by default.

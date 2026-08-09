# Tshell architecture

Tshell uses a layered, tortoise-shell-inspired defense model. Each plate produces an independent signal; policy combines those signals into an explainable verdict. No single rule, model, or operating-system hook is treated as complete protection.

```mermaid
flowchart LR
    U["Untrusted files and OS events"] --> S["Platform sensor"]
    S --> Q["Bounded scan queue"]
    Q --> H["Hash and signature rules"]
    Q --> F["Format and script heuristics"]
    Q --> B["Burst / ransomware heuristics"]
    H --> P["Policy and verdict engine"]
    F --> P
    B --> P
    P --> E["Audit event store"]
    P --> X["Reversible quarantine"]
    E --> A["Authenticated local API"]
    X --> A
    A --> D["Tshell dashboard and CLI"]
```

## Runtime components

- `tshell-core`: platform-neutral file identity, signatures, bounded static analysis, verdict scoring, events, and quarantine primitives.
- `tshell-agent`: asynchronous scan orchestration, portable filesystem watcher, ransomware burst detection, loopback API, and CLI.
- `frontend`: React dashboard consuming the local agent API. It has no privileged direct filesystem access.
- `rules`: operator-controlled, data-only detection rules. Production rule bundles must be signed before loading.
- `packaging`: OS startup integration and least-privilege deployment examples.

## Detection pipeline

1. Validate that the target is a regular file and reject symlink traversal.
2. Enforce configured size and deadline limits.
3. Read the file once where possible while computing SHA-256.
4. Identify content from magic bytes rather than trusting the extension.
5. Match exact hashes and bounded literal/hex rules.
6. Apply explainable format, script, entropy, and extension-mismatch heuristics.
7. Combine independent signals using policy thresholds.
8. Emit the file hash, signal identifiers, rule version, verdict, and action as an audit event.

Confirmed high-confidence detections may be quarantined. Medium-confidence findings remain visible for operator review. A lone generic heuristic must not cause destructive action.

## OS sensor strategy

The current portable sensor uses user-space filesystem notifications on Windows, Linux, and macOS. It is useful for rapid detection but cannot reliably stop execution before the file is opened.

| Platform | Portable MVP | Production enforcement path | Deployment constraint |
| --- | --- | --- | --- |
| Windows | Filesystem watcher and on-demand scan | ETW telemetry, AMSI providers, signed Filter Manager minifilter | Microsoft-assigned altitude, driver signing, HLK/HVCI validation |
| Linux | Filesystem watcher and on-demand scan | `fanotify` permission events; optional eBPF/LSM telemetry and policy | root/CAP_SYS_ADMIN, kernel feature detection, queue-overflow handling |
| macOS | Filesystem watcher and on-demand scan | Endpoint Security System Extension `AUTH`/`NOTIFY` events | Apple managed entitlement, Developer ID, notarization, user/MDM approval |

Native callbacks should only identify an object, consult a bounded verdict cache, and allow/deny. Complex parsers and cloud requests never run on an OS authorization deadline.

## Failure behavior

Consumer endpoints default to fail-open with a prominent degraded-state event if the sensor is unavailable or the decision deadline expires. A narrowly scoped enterprise policy may fail closed for known-malicious hashes or user-writable execution locations. Global fail-closed behavior is intentionally unsupported because it can deadlock or make a machine unbootable.

Quarantine uses content-addressed storage and separate metadata. Restore refuses destination collisions. Production hardening should add OS-backed key storage, encrypted quarantine containers, append-only remote audit replication, and signed TUF-style updates.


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

1. Validate that the target is a regular file and reject symlink traversal. The
   open itself is link-safe (`O_NOFOLLOW` on Unix,
   `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), so a reparse point swapped in
   after the metadata check cannot redirect the read to another file.
2. Enforce configured size and deadline limits.
3. Read the file once where possible while computing SHA-256.
4. Identify content from magic bytes rather than trusting the extension. An
   `MZ` stub is only reported as a Portable Executable once its `e_lfanew`
   offset resolves to a `PE\0\0` signature, so a confirmed executable and a
   text file that merely begins with those bytes are scored differently.
5. Match exact hashes and bounded literal/hex rules.
6. Read ZIP entry names from the central directory. Names only: nothing is
   decompressed, so a compression bomb has nothing to expand. This is what
   makes an executable entry or a VBA macro project inside a document-named
   container visible at all.
7. Apply explainable format, script, entropy, and extension-mismatch
   heuristics. Shannon entropy is measured over a bounded prefix and reported
   on every result as evidence, but only raises a signal when the extension
   promises text; compressed and media formats reach maximum entropy while
   being entirely benign.
8. Combine independent signals using policy thresholds.
9. Emit the file hash, signal identifiers, rule version, verdict, and action as an audit event.

Confirmed high-confidence detections may be quarantined. Medium-confidence findings remain visible for operator review. A lone generic heuristic must not cause destructive action.

## OS sensor strategy

The current portable sensor is a Tshell-owned polling loop: it walks the
configured watch roots on a bounded schedule, fingerprints regular files from
ordinary filesystem metadata, and diffs consecutive snapshots. It subscribes to
no operating-system notification or security-event API, so its coverage is
defined entirely by the snapshot interval and the traversal limits.

That has explicit consequences which must never be presented as real-time
protection: a file created and deleted between two snapshots is never observed,
a change that restores both size and timestamps is only caught by the periodic
full SHA-256 reconciliation pass, and nothing here can stop execution before a
file is opened.

| Platform | Portable MVP | Production enforcement path | Deployment constraint |
| --- | --- | --- | --- |
| Windows | Periodic snapshot diff and on-demand scan | ETW telemetry, AMSI providers, signed Filter Manager minifilter | Microsoft-assigned altitude, driver signing, HLK/HVCI validation |
| Linux | Periodic snapshot diff and on-demand scan | `fanotify` permission events; optional eBPF/LSM telemetry and policy | root/CAP_SYS_ADMIN, kernel feature detection, queue-overflow handling |
| macOS | Periodic snapshot diff and on-demand scan | Endpoint Security System Extension `AUTH`/`NOTIFY` events | Apple managed entitlement, Developer ID, notarization, user/MDM approval |

Native callbacks should only identify an object, consult a bounded verdict cache, and allow/deny. Complex parsers and cloud requests never run on an OS authorization deadline.

## Failure behavior

Consumer endpoints default to fail-open with a prominent degraded-state event if the sensor is unavailable or the decision deadline expires. A narrowly scoped enterprise policy may fail closed for known-malicious hashes or user-writable execution locations. Global fail-closed behavior is intentionally unsupported because it can deadlock or make a machine unbootable.

Quarantine uses content-addressed storage and separate metadata. Restore refuses destination collisions. Production hardening should add OS-backed key storage, encrypted quarantine containers, append-only remote audit replication, and signed TUF-style updates.


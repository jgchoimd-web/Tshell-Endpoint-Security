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

| Platform | Portable MVP | Pre-execution enforcement | Status |
| --- | --- | --- | --- |
| Windows | Periodic snapshot diff and on-demand scan | Signed Filter Manager minifilter; AMSI provider or WDAC policy generation as non-driver alternatives | **Not implemented.** Design only, in `platform/windows/kernel/`. Blocked on an EV certificate, Microsoft attestation signing, and an assigned altitude |
| Linux | Periodic snapshot diff and on-demand scan | `fanotify` `FAN_OPEN_EXEC_PERM`; optional eBPF/LSM telemetry | **Implemented** behind the `enforce` feature. Kernel mediated, not kernel resident. Needs `CAP_SYS_ADMIN` |
| macOS | Periodic snapshot diff and on-demand scan | Endpoint Security System Extension `AUTH` events | **Not implemented.** Requires an Apple managed entitlement, Developer ID, notarization, and user or MDM approval |

There is no ARM EL3 path and there will not be one. EL3 is Secure Monitor firmware below the operating system, signed by the SoC vendor or OEM with keys fused at manufacture. No downloadable endpoint product occupies EL3 on a shipped device.

Native callbacks should only identify an object, consult a bounded verdict cache, and allow/deny. Complex parsers and cloud requests never run on an OS authorization deadline.

## Failure behavior

Consumer endpoints default to fail-open with a prominent degraded-state event if the sensor is unavailable or the decision deadline expires.

Global fail-closed is now available on Linux as an explicit operator choice, and its risks are real rather than theoretical: denying the wrong image can leave a machine unable to boot or be repaired. It is therefore off by default and constrained by three rules the implementation enforces rather than documents. Marks are mount scoped and the root mount is refused without an explicit acknowledgement flag. A recovery allowlist always permits the shell, service manager, login, and privilege-escalation binaries an operator needs to reach and stop the agent. The agent exempts its own executable, because a fail-closed decision on its own helper processes would deadlock against a verdict it has not yet returned.

One boundary must not be misread. Fail-closed means "deny what cannot be classified **while the enforcer is answering**". It does not mean "deny if the enforcer is gone". When the process exits, the kernel closes the fanotify group and releases every outstanding permission event as *allow*. That is kernel behaviour and no user-space enforcer can override it; surviving enforcer death would require a signed kernel module, which this project does not ship.

The status API keeps capability and live state as separate fields, because conflating them is how a dashboard ends up claiming protection it does not have. `enforcement_available` answers "could this build enforce on this platform", and is true only for a Linux binary compiled with the `enforce` feature. `layers.pre_execution_blocking` answers "is this process blocking executions right now", and is always false for `serve`: enforcement lives in the separate `enforce` command, which owns its own fanotify group. A machine running both therefore reports an available capability from an API that is itself enforcing nothing.

Windows and macOS have no equivalent today. The Windows path is a signed Filter Manager minifilter, designed but deliberately unimplemented in `platform/windows/kernel/`; on Windows a fail-closed policy is more dangerous still, because `IRP_MJ_CREATE` covers the paging path and system libraries rather than only execution.

Quarantine uses content-addressed storage and separate metadata. Restore refuses destination collisions. Production hardening should add OS-backed key storage, encrypted quarantine containers, append-only remote audit replication, and signed TUF-style updates.


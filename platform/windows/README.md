# Windows protection and deployment

## Current portable protection

The current `tshell-agent` provides on-demand scans and post-observation
scanning of configured paths. The packaging example starts it as `SYSTEM` at
boot with Task Scheduler. This is intentional: the portable Rust process has not
implemented or verified the Service Control Manager dispatch and control
protocol, so registering the executable as a Windows service would create an
unreliable service rather than additional protection.

Malware verdicts come from the bundled Rust scanner and locally installed
rules. Hash matching, exact EICAR test detection, static file-format and script
heuristics, and custom rules run inside Tshell. The portable package does not
invoke Microsoft Defender, call AMSI for another provider's verdict, or require
either product to be enabled. Ordinary Windows file I/O and metadata APIs, the
portable watcher's periodic filesystem snapshot/diff loop, and Task Scheduler
for startup remain necessary. They supply bytes, change state, and process
lifecycle—not malware judgments.

Task Scheduler starts later than a boot-start driver, and the portable watcher
is not a pre-execution gate. A process may open or execute a file before it is
classified. A file created and deleted between snapshots may be missed, an
unreadable tree cannot be scanned, and a stopped task creates a coverage gap.
Running as `SYSTEM` broadens readable coverage but does not turn the watcher
into kernel enforcement.

The example uses fixed locations:

- executable: `%ProgramFiles%\Tshell\tshell-agent.exe`
- SYSTEM/Administrators-only dashboard: `%ProgramFiles%\Tshell\ui`
- configuration and private data: `%ProgramData%\Tshell`
- task: `Tshell Endpoint Security (Portable)`

Inheritance is removed from both Tshell roots and access is granted only to
`SYSTEM` and the built-in Administrators group. Configure quarantine beneath
`%ProgramData%\Tshell`, keep API listeners on loopback, and protect the API
token in the private configuration.

Authenticode verification in the installer checks the identity and integrity of
the Tshell executable. It is a package trust control, not delegation of scanned
file classification to Defender or another antivirus product.

Package the built `frontend/dist` tree without reparse points at the UI path,
under the same SYSTEM/Administrators-only ACL as the executable. Use absolute
service paths in the configuration; TOML accepts forward slashes on Windows:

```toml
[paths]
quarantine_dir = "C:/ProgramData/Tshell/quarantine"
rules_file = "C:/ProgramData/Tshell/config/rules.json"

[server]
ui_dir = "C:/Program Files/Tshell/ui"
# Deliberately invalid: replace with a unique random value of at least 32
# non-whitespace characters before starting the non-interactive task.
bearer_token = "REPLACE_ME"
```

Replace `C:` if the Windows Known Folders are located on another fixed volume.
The non-interactive `serve` command refuses to start without a bearer token of
at least 32 non-whitespace characters. Generate a different cryptographically
random token for every endpoint; never ship a shared example token. The
installer preserves that secret under the SYSTEM/Administrators-only data DACL.

## Optional production event and enforcement adapters

These adapters are not part of the portable package and are not alternative
verdict engines. They would deliver content or telemetry to the same Tshell
classifier, or enforce a verdict already made by Tshell:

1. Consume supported ETW providers for process, image, registry, and network
   telemetry. Use `SYSTEM` or the narrowly required session permissions, size
   buffers from measured load, inspect lost-event counters, and reconcile after
   any loss. ETW observation is not a blocking boundary.
2. A future Authenticode-signed Tshell AMSI provider could accept content from
   AMSI-aware applications and return the Tshell engine's own verdict in both
   32-bit and 64-bit hosts. The current package neither registers such a
   provider nor calls AMSI to obtain Defender's verdict. Keep any future
   in-process path minimal and move expensive classification behind a bounded
   broker.
3. Use a signed file-system minifilter for true pre-operation file decisions.
   Obtain a Microsoft-assigned altitude, use Filter Manager communication ports
   with an explicit security descriptor, send classification to the Tshell
   engine, and keep timeouts and fail-open or fail-closed behavior visible in
   endpoint health.
4. Add Windows Filtering Platform callouts only when network enforcement is in
   scope. Test drivers with HLK and memory-integrity/HVCI compatibility checks.

Driver installation, updates, and rollback require a production signing and
recovery design. A user-mode watcher must never be presented as equivalent to a
minifilter.

Relevant official documentation:

- [About Event Tracing for Windows](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing)
- [Controlling ETW sessions](https://learn.microsoft.com/en-us/windows/win32/etw/controlling-event-tracing-sessions)
- [ETW lost-event counters](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew)
- [Antimalware Scan Interface portal](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal)
- [Microsoft AMSI provider sample](https://github.com/microsoft/Windows-classic-samples/tree/main/Samples/AmsiProvider)
- [File-system minifilter drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts)
- [Minifilter user/kernel communication](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/communication-between-user-mode-and-kernel-mode)
- [Minifilter altitude allocation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/allocated-altitudes)
- [Minifilter INF files](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver)
- [Windows driver signing requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)
- [Driver compatibility with memory integrity](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/driver-compatibility-with-device-guard)

## Packaging example

From an elevated 64-bit PowerShell session, install a signed release binary and
a reviewed configuration using absolute local paths:

```powershell
.\packaging\windows\Install-Tshell.ps1 `
  -BinaryPath C:\build\release\tshell-agent.exe `
  -ConfigPath C:\build\release\tshell.toml
```

The installer requires a valid Authenticode signature.
`-ExpectedSignerThumbprint` can pin the release publisher certificate and should
be set by production packaging. `-AllowUnsigned` exists only for local
development and prints a warning. The installer refuses UNC/device paths,
alternate data streams, mapped network drives, source or managed-path reparse
points, and arbitrary destinations. It stages files under the fixed destination
roots, locks down ACLs, registers the fixed startup task as `SYSTEM`, and starts
it.

Before anything is copied, the installer reads `[server]` from the supplied
configuration and refuses to continue when the scheduled task could not actually
run: a missing `bearer_token`, a token shorter than 32 UTF-8 bytes, a token
containing whitespace, a token still set to a documented placeholder, or a
non-loopback `bind`. This matters because Task Scheduler starts `serve`
non-interactively, where the agent deliberately exits rather than invent an
ephemeral secret. Without the check the installer would register a task, start a
process that immediately exits, and still report success.

After starting the task the installer waits for it to reach the `Running` state
and fails loudly with the recorded last-run result if it does not. A registered
task that is not running means the endpoint is **not** protected.

Check `Get-ScheduledTask -TaskName 'Tshell Endpoint Security (Portable)'` and the
agent health endpoint before treating the endpoint as protected. Note that a
healthy agent reports `degraded` until its first reconciliation scan finishes,
because changes made while the agent was stopped have not been classified yet.

Removal preserves `%ProgramData%\Tshell` by default:

```powershell
.\packaging\windows\Remove-Tshell.ps1
```

Use `-PurgeData` only when configuration, quarantine, and other private state
should also be permanently deleted.

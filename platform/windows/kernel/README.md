# Windows kernel enforcement: design, not an implementation

> **Status: DESIGN ONLY. Nothing in this directory has been compiled, signed,
> loaded, or tested.** There is no working Tshell kernel driver. The skeleton in
> `TshellFilter.c` exists so the design is concrete and reviewable, not because
> it is close to shipping. Do not present it to anyone as kernel protection that
> exists today.

## Why there is no driver here

Ring 0 on Windows is not gated on writing the code. It is gated on credentials
and programme membership this project does not have:

| Requirement | Why it blocks us | Who grants it |
| --- | --- | --- |
| EV code-signing certificate | Unsigned kernel code will not load on any 64-bit Windows | A commercial CA, after organisation vetting |
| Microsoft attestation signing | Every production driver must be counter-signed by Microsoft | Microsoft, via the Partner Center hardware programme |
| Assigned minifilter altitude | Two filters at the same altitude corrupt the ordering guarantees Filter Manager depends on | Microsoft, on request |
| Microsoft Virus Initiative | Required before an anti-malware driver may be boot-start (ELAM) | Microsoft, and it requires third-party lab certification first |
| HLK + HVCI validation | Memory-integrity incompatible drivers break on modern Windows | Microsoft HLK test suite |

The build machine used for this project has **no code-signing certificate at
all**, Secure Boot disabled, and no test-signing configuration. Producing a
"driver" here would yield an artefact that cannot load on any customer machine
and could not be honestly described as protection.

There is also no ARM EL3 story, and there cannot be. EL3 is the Secure Monitor
firmware level *below* the operating system. Code there is signed by the SoC
vendor or OEM with keys fused at manufacture. No downloadable endpoint product
occupies EL3 on a shipped device. Any claim otherwise would be false.

## What the driver would do

The enforcement point is `IRP_MJ_CREATE` pre-operation in a Filter Manager
minifilter. That is where a file open can be refused before any handle exists,
which is what makes it a genuine pre-execution gate rather than after-the-fact
observation.

```
  user process                minifilter (ring 0)          Tshell service
       |                              |                          |
       |-- CreateFile / image load -->|                          |
       |                              |-- cache lookup           |
       |                              |   hit -> allow/deny      |
       |                              |                          |
       |                              |-- FltSendMessage ------->| bounded scan
       |                              |<-- verdict --------------|
       |<-- STATUS_VIRUS_INFECTED ----|                          |
```

Design constraints that are not negotiable:

- **The kernel side stays small.** It identifies the file, consults a bounded
  verdict cache, and asks a user-mode service. No parsing, no archive handling,
  no allocation proportional to attacker input in ring 0. A bug there is a bugcheck.
- **Every wait is bounded.** `FltSendMessage` gets an explicit timeout. A
  service that stops answering must not hang every file open on the machine.
- **Cache only immutable inputs.** A verdict may be cached against file identity
  plus a change marker (USN / `FILE_OBJECTID_BUFFER`), never against a path.
- **Recovery path.** The driver must honour a registry-set bypass so a machine
  denied into unusability can boot and be repaired, mirroring the recovery
  allowlist in the Linux enforcer.

## Fail-closed on Windows

The Linux enforcer implements global fail-closed at the operator's request. The
same policy on Windows is materially more dangerous: `IRP_MJ_CREATE` covers
every file open, not just execution, so a fail-closed default that also caught
data files could deny the paging path or a system DLL and bugcheck the machine.

If this driver is ever built, fail-closed must be scoped to image activation
(`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` / image-load callbacks) rather
than all creates, and it must ship with the registry bypass above.

## Honest alternatives available today

Neither is ring 0, and both should be described as what they are:

- **AMSI provider.** A COM server that script hosts and applications submit
  content to. Still needs Authenticode signing, and it only sees what the host
  chooses to submit, so it is not a general execution gate.
- **WDAC / AppLocker policy generation.** Tshell can emit policy from its own
  verdicts and let the platform enforce it. The enforcement is Microsoft's, not
  ours, which is a feature: it is already signed, tested, and supported.

The second option is the realistic path to execution control on Windows for a
project of this size, and it requires no driver.

## Checklist before any of this becomes real

1. Obtain an EV certificate and enrol in the Partner Center hardware programme.
2. Request a minifilter altitude in the anti-virus range and use only that value.
3. Build with the WDK, enable Driver Verifier and Static Driver Verifier.
4. Test exclusively in VMs with kernel debugging attached. Never on a host that
   matters.
5. Pass HLK, including memory-integrity/HVCI compatibility.
6. Apply for Microsoft Virus Initiative membership before attempting ELAM.
7. Design update and rollback first: a bad driver update is an unbootable fleet.

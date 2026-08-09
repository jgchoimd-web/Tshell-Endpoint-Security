# Tshell repository threat model

## Overview

Tshell is a local endpoint-security agent and dashboard for Windows, Linux, and macOS. It reads attacker-controlled files, observes filesystem activity, applies data-only detection rules, records security events, and can move confirmed threats into a reversible quarantine store. The portable implementation is user-space protection; OS-specific enforcement integrations are separate privileged components.

The assets that matter most are operating-system availability and integrity, user data, credentials, detection policy, rule/update trust roots, quarantine contents and metadata, and the audit trail that explains each response.

## Threat Model, Trust Boundaries, and Assumptions

Trust boundaries are:

- untrusted file and event data crossing into the bounded scanner;
- the unprivileged dashboard or CLI crossing into the local agent API;
- user-space components crossing into an OS sensor or privileged broker;
- active user files crossing into quarantine and later back during restore;
- operator-authored rules and downloaded updates crossing into the running engine;
- build and release infrastructure crossing into installed endpoints.

Attacker-controlled inputs include file bytes, names, paths, links/reparse points, archives, timing and event volume, process ancestry, API requests from a compromised local user, and network-provided update bytes. Operator-controlled inputs include scan roots, policy thresholds, exclusions, restoration destinations, and rule bundles. Developer-controlled inputs include dependencies, CI configuration, release keys, native entitlements, and driver code.

The model assumes the OS kernel and platform trust store are initially sound. An attacker who already has unrestricted kernel, hypervisor, firmware, root, or SYSTEM control can hide from or disable an on-host agent; Tshell should make tampering observable but cannot promise prevention in that state. Recovery then requires a trusted offline environment.

Repository-wide invariants are defined in `SECURITY.md`. In particular, parsing is bounded, API operations are enumerated rather than command-like, quarantine is non-executable and reversible, restore never overwrites by default, and degraded sensors are never reported as healthy.

## Attack Surface, Mitigations, and Attacker Stories

### Scanner and rule engine

An adversary can submit huge, sparse, deeply nested, polyglot, malformed, or concurrently modified files. Relevant failures include parser memory corruption, decompression bombs, unbounded regular expressions, time-of-check/time-of-use swaps, and a crafted rule that turns data into executable behavior. The MVP limits file size and recursion, recognizes links, avoids external command invocation, uses fixed rule types, and records explainable signal identifiers. Production parser workers should additionally be sandboxed without network access and fuzzed continuously.

### Filesystem watcher and behavior detector

An adversary can generate a flood that overflows the OS queue, rename files faster than debounce logic, or write through an observation path the portable sensor does not cover. Raw event counts must reach ransomware heuristics before UI debounce. Overflow, lost events, unsupported mounts, and sensor restarts must transition protection to degraded and schedule a reconciliation scan.

### Local API and dashboard

Malicious local web content may attempt DNS rebinding or cross-origin requests, while a local user may invoke restore or change policy. The agent binds only to explicit loopback, validates bearer credentials and request size, rejects permissive CORS, and exposes enumerated operations. A production privileged broker should replace TCP with a Windows named pipe, Unix domain socket, or macOS XPC and authenticate peer credentials.

### Quarantine and restore

The highest-risk stories are arbitrary-file read/write through traversal, symlink or reparse-point races, swapping a file after it was scanned, executing directly from quarantine, restoring over a protected file, and metadata tampering. Storage is content-addressed, non-executable where the platform permits, and separate from the original tree; file hashes are revalidated; restore rejects collisions and unsafe paths. Reads open the link itself rather than its target on every platform (`O_NOFOLLOW`, `FILE_FLAG_OPEN_REPARSE_POINT`), quarantine renames the source aside before copying so the inspected bytes and the deleted name are the same object, restore refuses a destination whose final component names an NTFS alternate data stream, and restored Unix permissions drop set-user-ID, set-group-ID, and sticky bits. Quarantine metadata is still trusted input to restore: an attacker who can already write the store directory can choose a restore destination, so that directory's ownership and mode remain a load-bearing control. Production storage should use an authenticated encrypted container and OS-backed keys.

### Updates and supply chain

A compromised rule feed or release pipeline could disable detections or deliver privileged code to every endpoint. HTTPS alone does not address freeze, rollback, or repository compromise. Production releases require offline root keys, threshold signatures, signed versioned manifests, expiry, monotonic version checks, staged rollout, A/B installation, health checks, SBOMs, provenance, and automatic rollback.

## Severity Calibration (Critical, High, Medium, Low)

- **Critical:** unauthenticated local-agent code execution as root/SYSTEM, signature bypass in privileged updates, quarantine restore that overwrites an arbitrary protected path, or a scanner escape from a privileged context.
- **High:** reliable protection-disablement without a degraded alert, broad ransomware prevention failure caused by policy logic, unauthorized rule/exclusion changes, or a native sensor bug that destabilizes the OS.
- **Medium:** bounded denial of service requiring agent restart, exposure of sensitive file paths or hashes to an unauthorized local user, or an avoidable false positive that quarantines a noncritical file but remains recoverable.
- **Low:** a dashboard-only status error that cannot change security state, non-sensitive diagnostic disclosure, or a local usability flaw with no effect on policy or response.

Out of scope for the portable MVP are guaranteed prevention after kernel compromise, firmware/bootkit remediation, and full ransomware rollback without a trusted pre-attack snapshot. These limitations must remain visible in product claims.


# Tshell security policy

Tshell is an endpoint-security agent that processes attacker-controlled files while holding access to sensitive local resources. Security fixes take precedence over feature work.

## Security invariants

- Untrusted input must never be interpreted as a shell command.
- Scanning must be bounded by file-size, recursion-depth, CPU-time, and memory limits.
- Quarantine is reversible by default; permanent deletion is never an automatic response.
- A quarantined object must not be executable and must be addressed by verified content hash.
- Restore must revalidate metadata and content, reject path traversal, and never overwrite an existing destination unless an operator explicitly chooses a separate safe workflow.
- Privileged operations must not be exposed on a non-loopback TCP interface. Local API requests require authentication even on loopback.
- Rules, policies, and updates are data, not executable instructions. Production update bundles must be signed and rollback-resistant.
- Sensor loss, queue overflow, or an unsupported enforcement API must be shown as degraded protection, never as fully protected.
- A scanner or sensor failure must not prevent the operating system from booting.

## Current trust boundary

The portable MVP uses a user-space file watcher and local scanning engine. It can detect and quarantine files after they are observed, but it is not a kernel-backed pre-execution blocker. Production enforcement requires the documented native sensors for each operating system.

The web dashboard is an untrusted client of the local agent. It may request enumerated operations only and never supplies commands for execution.

## Reporting a vulnerability

Do not publish exploitable details before a fix is available. Use the repository host's private security-advisory channel and include the affected version, operating system, reproduction steps, impact, and any suggested mitigation. Do not attach live malware; use a harmless reproducer or encrypted sample only after a maintainer requests it.

The repository-wide threat model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).


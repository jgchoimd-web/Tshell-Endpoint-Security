# macOS protection and deployment

## Current portable protection

The current package is deliberately a daemon fallback. It runs the portable
`tshell-agent` as a root LaunchDaemon and provides on-demand scans plus
post-observation scanning of configured paths. It does **not** contain an
Endpoint Security system extension or the restricted
`com.apple.developer.endpoint-security.client` entitlement. It therefore cannot
make pre-operation `AUTH` decisions, and a file may be opened or executed before
the portable watcher classifies it.

Malware verdicts come from the bundled Rust scanner and locally installed
rules. Hash matching, exact EICAR test detection, static file-format and script
heuristics, and custom rules run inside Tshell. The portable package does not
query XProtect, Gatekeeper, or Endpoint Security for a scanned-file verdict and
does not require an Endpoint Security entitlement. It necessarily uses ordinary
macOS file I/O and metadata facilities, the portable watcher's periodic
filesystem snapshot/diff loop, and launchd for process lifecycle. Those
facilities supply bytes, change state, and execution—not malware judgments.

Running as root does not bypass Transparency, Consent, and Control (TCC).
Protected locations can still require Full Disk Access. The example installer
does not attempt to grant or modify TCC permissions; those must be approved by
the administrator or deployed with an authorized Privacy Preferences Policy
Control (PPPC) profile.

Code-signature and Gatekeeper assessment in the installer authenticate the
Tshell executable itself. They are package trust controls, not XProtect-backed
classification of files later scanned by Tshell.

The LaunchDaemon uses these fixed locations:

- executable: `/Library/PrivilegedHelperTools/com.tshell.agent`
- configuration: `/Library/Application Support/Tshell/tshell.toml`
- private state and suggested quarantine:
  `/Library/Application Support/Tshell/state`
- root-owned, read-only dashboard:
  `/Library/Application Support/Tshell/ui`
- logs: `/Library/Logs/Tshell`

Keep API listeners on loopback, store their token in the root-readable
configuration, and configure the quarantine under the private state directory.
Package the built `frontend/dist` tree without symlinks at the UI path, with
directories mode `0555` and regular files mode `0444`. Use absolute service
paths in the configuration:

```toml
[paths]
quarantine_dir = "/Library/Application Support/Tshell/state/quarantine"
rules_file = "/Library/Application Support/Tshell/rules.json"

[server]
ui_dir = "/Library/Application Support/Tshell/ui"
# Deliberately invalid: replace with a unique random value of at least 32
# non-whitespace characters before starting the non-interactive service.
bearer_token = "REPLACE_ME"
```

The non-interactive `serve` command refuses to start without a bearer token of
at least 32 non-whitespace characters. Generate a different cryptographically
random token for every endpoint; never ship a shared example token. The
installer copies the reviewed configuration as root-only mode `0600` and does
not invent or print that secret.

## Optional production event and enforcement adapter

Endpoint Security is not a malware verdict service and is not part of the
portable package. A future system extension would deliver `AUTH` and `NOTIFY`
events to the same Tshell classifier and enforce Tshell's response. Such an
adapter should live inside a signed host application:

1. Give the host application
   `com.apple.developer.system-extension.install`.
2. Request Apple's managed Endpoint Security capability and give the extension
   `com.apple.developer.endpoint-security.client`.
3. Run the extension as root, sign the host and extension with the same Team ID,
   notarize the package, and verify the designated requirements during updates.
4. Obtain system-extension approval and Full Disk Access interactively or by
   MDM. Neither root nor an installer script may silently bypass these controls.
5. Answer `AUTH` events before each message's deadline. Cache only decisions
   whose policy inputs are immutable, and fail according to an explicit policy
   when the classifier is unavailable.
6. Track per-event-type sequence numbers and `global_seq_num`, report drops as
   degraded protection, and run reconciliation scans after any gap.

Endpoint Security socket events describe Unix-domain IPC, not general TCP/UDP
traffic. Use a Network Extension content filter for network enforcement rather
than presenting the Endpoint Security client as a complete network control.

Relevant official documentation:

- [Endpoint Security framework](https://developer.apple.com/documentation/endpointsecurity)
- [System Extensions framework](https://developer.apple.com/documentation/systemextensions)
- [Installing system extensions and drivers](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers)
- [Requesting access to managed capabilities](https://developer.apple.com/help/account/manage-capabilities/requesting-access-to-managed-capabilities/)
- [Deploying system extensions with device management](https://support.apple.com/guide/deployment/system-extensions-depa5fb8376f/web)
- [Privacy Preferences Policy Control payload](https://support.apple.com/guide/deployment/privacy-preferences-policy-control-payload-dep38df53c2a/web)
- [Endpoint Security message deadline](https://developer.apple.com/documentation/endpointsecurity/es_message_t/deadline)
- [Endpoint Security global sequence number](https://developer.apple.com/documentation/endpointsecurity/es_message_t/global_seq_num)
- [Network Extension content filters](https://developer.apple.com/documentation/networkextension/content-filter-providers)

## Packaging example

Run the installer as root from the packaging directory. By default it requires
a non-ad-hoc signature with a Team ID and acceptance by the local Gatekeeper
policy:

```sh
sudo sh ./packaging/macos/install.sh \
  /absolute/path/to/tshell-agent \
  /absolute/path/to/tshell.toml
```

For local development only, `--allow-unsigned` permits an unsigned executable
and prints a warning. A production package should additionally pin its expected
Team ID or designated requirement. The installer accepts only absolute regular-file
sources; refuses symlinked managed paths; stages replacements in the destination
directory; checks the plist; and then bootstraps the LaunchDaemon.

Before anything is copied, the installer reads `[server]` from the supplied
configuration and refuses to continue when the LaunchDaemon could not actually
run: a missing `bearer_token`, a token shorter than 32 bytes, a token containing
whitespace, a token still set to a documented placeholder, or a non-loopback
`bind`. `launchd` starts `serve` non-interactively, where the agent deliberately
exits rather than invent an ephemeral secret, so without this check the
installer would bootstrap a daemon that immediately exits and still report
success.

After `launchctl kickstart` the installer polls `launchctl print` for a running
state and exits non-zero if the daemon is not running. A bootstrapped daemon
that is not running means the endpoint is **not** protected.

Inspect the result before treating the endpoint as protected. Note that a
healthy agent reports `degraded` until its first reconciliation scan finishes,
because changes made while the agent was stopped have not been classified yet:

```sh
sudo launchctl print system/com.tshell.agent
sudo tail -n 100 /Library/Logs/Tshell/agent.stderr.log
```

Uninstalling preserves configuration, state, quarantine, and logs by default:

```sh
sudo sh ./packaging/macos/remove.sh
```

Use `--purge-data` only when those fixed Tshell directories should also be
permanently removed.

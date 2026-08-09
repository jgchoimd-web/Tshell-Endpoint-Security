# Packaging

Three installer formats are produced from one tested build per platform. The
binary is compiled and verified first, then packaged; nothing is rebuilt inside
the packaging step, so the artifact is exactly what was tested.

| Format | File | Scope |
| --- | --- | --- |
| Windows | `Tshell-Endpoint-Security-<version>-x86_64-setup.exe` | Desktop application, per-machine install |
| RPM | `tshell-endpoint-security-<version>-1.x86_64.rpm` | Desktop application **and** system service |
| Flatpak | `Tshell-Endpoint-Security-<version>-x86_64.flatpak` | Desktop application only, sandboxed |

## What each one does and does not install

**Windows (`packaging/windows/Tshell.iss`, Inno Setup).** Installs the agent,
the dashboard, and the deployment scripts, and creates a start-menu entry that
opens the native window. It writes a starter configuration only when none
exists, so reinstalling never overwrites a reviewed policy or a live token, and
it strips inheritance on `%ProgramData%\Tshell` so only SYSTEM and
Administrators can read the quarantine store.

It deliberately does **not** register the background SYSTEM service. That path
needs a reviewed configuration with a real bearer token, and
`Install-Tshell.ps1` validates the configuration before registering anything. A
one-click SYSTEM service with a generated config is exactly the kind of silent
privileged install this project avoids.

**RPM (`packaging/linux/tshell.spec`).** Installs the agent, dashboard, systemd
unit, sysusers and tmpfiles fragments, and a desktop entry. The unit is **not**
enabled automatically: the shipped `/etc/tshell/tshell.toml` has no bearer
token, and the service refuses to start without one. That is intentional, and it
forces a unique value per endpoint. Generate one, then enable the unit:

```sh
sudo systemctl enable --now tshell-agent.service
sleep 3
sudo systemctl is-active --quiet tshell-agent.service || sudo journalctl -u tshell-agent -n 50 --no-pager
```

The desktop entry (`tshell-desktop`) is separate from the service. It runs as
the logged-in user with a per-user configuration and quarantine under `$HOME`,
because a desktop user cannot write the root-owned service state and should not
be asked to run the GUI as root.

**Flatpak (`packaging/flatpak/com.tshell.EndpointSecurity.yml`).** The
user-session application only.

A sandboxed application cannot be a whole-machine endpoint sensor, and
presenting it as one would be dishonest. It sees what the sandbox grants:
`--filesystem=home` by default, so it can scan and quarantine the user's own
files and nothing else. Whole-machine coverage needs the RPM and its service.

It is built with **no `--share=network`**. Flatpak then gives the sandbox its
own network namespace containing only loopback, which is all the local dashboard
needs. For a program that parses attacker-controlled files, that is a real
containment boundary rather than a formality.

## Building

Windows, from a machine with Rust and Inno Setup 6:

```powershell
pnpm --dir frontend build
cargo build --release -p tshell-agent --features desktop
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" /DAppVersion=0.1.0 /O.\dist packaging\windows\Tshell.iss
```

Linux, from a machine with Rust, WebKitGTK development packages, `rpm`,
`flatpak-builder`, and `elfutils`:

```sh
pnpm --dir frontend build
cargo build --release -p tshell-agent --features desktop
# then stage the artifacts and run rpmbuild / flatpak-builder as described in
# the spec and manifest headers
```

The Flatpak needs `org.gnome.Platform//49` and `org.gnome.Sdk//49`. That runtime
carries `libwebkit2gtk-4.1`, which the native window links against.

## Signing

None of these artifacts are signed. The Windows installer is unsigned, so
SmartScreen will warn; the RPM has no GPG signature; the Flatpak bundle is not
signed with a GPG key. Production releases must sign all three and publish the
signing identities. Verify the published SHA-256 checksums until then.

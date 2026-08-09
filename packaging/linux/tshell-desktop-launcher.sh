#!/usr/bin/env bash
# Launch the Tshell dashboard in a native window for the current desktop user.
#
# This is deliberately separate from the system service. The service runs as the
# unprivileged `tshell` account with a root-owned configuration and a root-only
# quarantine store under /var/lib/tshell; a desktop user cannot write either.
# Rather than ask a user to run the GUI as root, this creates a per-user
# configuration and quarantine under their own home directory.
#
# Consequence, stated plainly: this session only sees what the invoking user can
# read, and its quarantine is separate from the system service's.
set -euo pipefail

AGENT=/usr/libexec/tshell/tshell-agent
UI_DIR=/usr/share/tshell/ui
RULES=/etc/tshell/rules.json

CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}/tshell"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/tshell"
CONFIG="$CONFIG_HOME/tshell.toml"

mkdir -p "$CONFIG_HOME" "$DATA_HOME/quarantine"
chmod 700 "$CONFIG_HOME" "$DATA_HOME" "$DATA_HOME/quarantine"

if [ ! -f "$CONFIG" ]; then
  umask 077
  cat > "$CONFIG" <<EOF
# Per-user Tshell configuration, created on first launch.
# The desktop window injects an ephemeral token, so none is stored here.

[server]
bind = "127.0.0.1:8765"
allowed_origins = []
ui_dir = "$UI_DIR"
event_capacity = 2000

[paths]
quarantine_dir = "$DATA_HOME/quarantine"
rules_file = "$RULES"
# Add directories to observe. An empty list keeps the agent in on-demand-only
# mode, and it will honestly report \`degraded\` rather than full coverage.
watch_paths = []
EOF
fi

exec "$AGENT" --config "$CONFIG" serve --window "$@"

#!/usr/bin/env bash
# Flatpak entry point for the Tshell dashboard.
#
# Inside the sandbox everything lives under /app, and per-user state lives in
# the Flatpak data directory, which is already private to this application.
set -euo pipefail

AGENT=/app/bin/tshell-agent
UI_DIR=/app/share/tshell/ui
RULES=/app/share/tshell/rules.json

CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG="$CONFIG_HOME/tshell.toml"

mkdir -p "$CONFIG_HOME" "$DATA_HOME/quarantine"
chmod 700 "$DATA_HOME/quarantine" 2>/dev/null || true

if [ ! -f "$CONFIG" ]; then
  umask 077
  cat > "$CONFIG" <<EOF
# Per-user Tshell configuration, created on first launch inside Flatpak.
# The desktop window injects an ephemeral token, so none is stored here.

[server]
bind = "127.0.0.1:8765"
allowed_origins = []
ui_dir = "$UI_DIR"
event_capacity = 2000

[paths]
quarantine_dir = "$DATA_HOME/quarantine"
rules_file = "$RULES"
# Add directories to observe. Only paths this sandbox can actually read are
# visible; an empty list keeps the agent in on-demand-only mode and it will
# report \`degraded\` rather than claiming coverage.
watch_paths = []
EOF
fi

exec "$AGENT" --config "$CONFIG" serve --window "$@"

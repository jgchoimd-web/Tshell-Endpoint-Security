#!/bin/sh
set -eu

umask 077

LABEL='com.tshell.agent'
HELPER_DIR='/Library/PrivilegedHelperTools'
HELPER_PATH='/Library/PrivilegedHelperTools/com.tshell.agent'
CONFIG_ROOT='/Library/Application Support/Tshell'
CONFIG_PATH='/Library/Application Support/Tshell/tshell.toml'
STATE_ROOT='/Library/Application Support/Tshell/state'
QUARANTINE_ROOT='/Library/Application Support/Tshell/state/quarantine'
UI_ROOT='/Library/Application Support/Tshell/ui'
LOG_ROOT='/Library/Logs/Tshell'
PLIST_DIR='/Library/LaunchDaemons'
PLIST_PATH='/Library/LaunchDaemons/com.tshell.agent.plist'

usage() {
  echo "Usage: sudo $0 [--allow-unsigned] /absolute/path/to/tshell-agent /absolute/path/to/tshell.toml" >&2
  exit 64
}

die() {
  echo "install.sh: $*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

verify_release_binary() {
  release_path=$1

  codesign --verify --strict --verbose=2 "$release_path" || return 1
  signature_details=$(codesign -d --verbose=4 "$release_path" 2>&1) || return 1
  if printf '%s\n' "$signature_details" | grep -q '^Signature=adhoc$'; then
    return 1
  fi
  if ! printf '%s\n' "$signature_details" |
    grep -Eq '^TeamIdentifier=[[:alnum:]]+$'
  then
    return 1
  fi
  spctl --assess --type execute --verbose=2 "$release_path"
}

resolve_source_file() {
  source_path=$1
  purpose=$2

  case "$source_path" in
    /*) ;;
    *) die "$purpose path must be absolute: $source_path" ;;
  esac

  [ ! -L "$source_path" ] || die "$purpose path must not be a symbolic link: $source_path"
  [ -f "$source_path" ] || die "$purpose path is not a regular file: $source_path"

  source_dir=$(dirname "$source_path")
  source_name=$(basename "$source_path")
  canonical_dir=$(CDPATH= cd -P "$source_dir" 2>/dev/null && pwd -P) ||
    die "cannot resolve $purpose directory: $source_dir"
  canonical_path="$canonical_dir/$source_name"

  [ ! -L "$canonical_path" ] || die "$purpose resolves to a symbolic link: $canonical_path"
  [ -f "$canonical_path" ] || die "$purpose disappeared while resolving: $canonical_path"
  printf '%s\n' "$canonical_path"
}

refuse_symlink() {
  [ ! -L "$1" ] || die "managed path must not be a symbolic link: $1"
}

# Read one key from the [server] table. Deliberately minimal: it only has to
# recognise the quoted scalars this package documents.
toml_server_value() {
  awk -v want="$2" '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[/ {
      section = $0
      sub(/^[[:space:]]*\[[[:space:]]*/, "", section)
      sub(/[[:space:]]*\].*$/, "", section)
      next
    }
    section != "server" { next }
    {
      line = $0
      sub(/^[[:space:]]*/, "", line)
      eq = index(line, "=")
      if (eq == 0) next
      name = substr(line, 1, eq - 1)
      gsub(/[[:space:]]/, "", name)
      if (name != want) next
      value = substr(line, eq + 1)
      sub(/^[[:space:]]*/, "", value)
      if (substr(value, 1, 1) == "\"") {
        value = substr(value, 2)
        q = index(value, "\"")
        if (q > 0) value = substr(value, 1, q - 1)
      } else if (substr(value, 1, 1) == "\047") {
        value = substr(value, 2)
        q = index(value, "\047")
        if (q > 0) value = substr(value, 1, q - 1)
      } else {
        sub(/[[:space:]]*#.*$/, "", value)
        sub(/[[:space:]]*$/, "", value)
      }
      print value
      exit
    }
  ' "$1"
}

# The LaunchDaemon runs non-interactively, where `serve` refuses to start
# without a real bearer token. Checking here stops the installer from
# bootstrapping a daemon that exits immediately and still reporting success.
assert_service_ready_config() {
  config_path=$1

  token=$(toml_server_value "$config_path" bearer_token)
  [ -n "$token" ] ||
    die "configuration does not set [server] bearer_token; a non-interactive 'serve' refuses to start without one, so this endpoint would be installed but unprotected: $config_path"
  case "$token" in
    *[[:space:]]*) die "[server] bearer_token must not contain whitespace" ;;
    REPLACE_ME | CHANGE_ME | replace-with-at-least-32-random-characters)
      die "[server] bearer_token is still the documented placeholder; generate a unique cryptographically random value for every endpoint" ;;
  esac
  token_bytes=$(printf '%s' "$token" | wc -c | tr -d '[:space:]')
  [ "$token_bytes" -ge 32 ] ||
    die "[server] bearer_token must be at least 32 non-whitespace characters; found $token_bytes"

  bind=$(toml_server_value "$config_path" bind)
  if [ -n "$bind" ]; then
    case "$bind" in
      127.*|'[::1]:'*|::1|localhost:*) ;;
      *) die "[server] bind must be an explicit loopback address; refusing $bind" ;;
    esac
  fi
}

# `serve` runs until stopped, so a daemon that is not running shortly after
# bootstrap has already exited with an error.
assert_daemon_is_running() {
  attempt=0
  while [ "$attempt" -lt 10 ]; do
    if launchctl print "system/$LABEL" 2>/dev/null |
      grep -Eq '^[[:space:]]*state = running$'
    then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  echo "install.sh: $LABEL was bootstrapped but is not running." >&2
  echo "install.sh: THIS ENDPOINT IS NOT PROTECTED. Inspect:" >&2
  echo "  sudo launchctl print system/$LABEL" >&2
  echo "  sudo tail -n 100 $LOG_ROOT/agent.stderr.log" >&2
  exit 1
}

[ "$(id -u)" -eq 0 ] || die "run this installer as root"

ALLOW_UNSIGNED=0
if [ "$#" -eq 3 ] && [ "$1" = "--allow-unsigned" ]; then
  ALLOW_UNSIGNED=1
  shift
fi
[ "$#" -eq 2 ] || usage

require_command awk
require_command codesign
require_command grep
require_command install
require_command launchctl
require_command plutil
require_command spctl
require_command tr
require_command wc

BINARY_SOURCE=$(resolve_source_file "$1" "agent executable")
CONFIG_SOURCE=$(resolve_source_file "$2" "configuration")
# Fail before touching the system, so a rejected configuration never leaves a
# half-installed endpoint behind.
assert_service_ready_config "$CONFIG_SOURCE"
SCRIPT_DIR=$(CDPATH= cd -P "$(dirname "$0")" 2>/dev/null && pwd -P) ||
  die "cannot resolve packaging directory"
PLIST_SOURCE=$(resolve_source_file "$SCRIPT_DIR/com.tshell.agent.plist" "LaunchDaemon plist")

if [ "$ALLOW_UNSIGNED" -eq 0 ]; then
  verify_release_binary "$BINARY_SOURCE" ||
    die "agent signature or Gatekeeper assessment failed; use --allow-unsigned only for local development"
else
  echo "WARNING: installing an unsigned or unverified development executable" >&2
fi

for managed_path in \
  "$HELPER_PATH" \
  "$HELPER_DIR" \
  "$CONFIG_ROOT" \
  "$CONFIG_PATH" \
  "$STATE_ROOT" \
  "$QUARANTINE_ROOT" \
  "$UI_ROOT" \
  "$LOG_ROOT" \
  "$PLIST_DIR" \
  "$PLIST_PATH"
do
  refuse_symlink "$managed_path"
done

for managed_parent in '/Library/Application Support' '/Library/Logs'
do
  refuse_symlink "$managed_parent"
done

[ ! -e "$HELPER_DIR" ] || [ -d "$HELPER_DIR" ] ||
  die "helper parent is not a directory: $HELPER_DIR"
[ ! -e "$PLIST_DIR" ] || [ -d "$PLIST_DIR" ] ||
  die "LaunchDaemons parent is not a directory: $PLIST_DIR"

if [ ! -d "$HELPER_DIR" ]; then
  install -d -o root -g wheel -m 0755 "$HELPER_DIR"
fi
if [ ! -d "$PLIST_DIR" ]; then
  install -d -o root -g wheel -m 0755 "$PLIST_DIR"
fi
install -d -o root -g wheel -m 0700 "$CONFIG_ROOT"
install -d -o root -g wheel -m 0700 "$STATE_ROOT"
install -d -o root -g wheel -m 0700 "$QUARANTINE_ROOT"
install -d -o root -g wheel -m 0750 "$LOG_ROOT"

STAGED_HELPER="${HELPER_PATH}.new.$$"
STAGED_CONFIG="${CONFIG_PATH}.new.$$"
STAGED_PLIST="${PLIST_PATH}.new.$$"

cleanup() {
  rm -f "$STAGED_HELPER" "$STAGED_CONFIG" "$STAGED_PLIST"
}
trap cleanup 0 1 2 15

install -o root -g wheel -m 0755 "$BINARY_SOURCE" "$STAGED_HELPER"
install -o root -g wheel -m 0600 "$CONFIG_SOURCE" "$STAGED_CONFIG"
install -o root -g wheel -m 0644 "$PLIST_SOURCE" "$STAGED_PLIST"
plutil -lint "$STAGED_PLIST" >/dev/null

if [ "$ALLOW_UNSIGNED" -eq 0 ]; then
  verify_release_binary "$STAGED_HELPER" ||
    die "staged agent signature or Gatekeeper assessment failed"
fi

mv -f "$STAGED_HELPER" "$HELPER_PATH"
mv -f "$STAGED_CONFIG" "$CONFIG_PATH"
mv -f "$STAGED_PLIST" "$PLIST_PATH"

if launchctl print "system/$LABEL" >/dev/null 2>&1; then
  launchctl bootout "system/$LABEL" ||
    die "could not stop the existing LaunchDaemon"
fi

launchctl bootstrap system "$PLIST_PATH"
launchctl enable "system/$LABEL"
launchctl kickstart -k "system/$LABEL"
assert_daemon_is_running

echo "Installed $LABEL as a portable LaunchDaemon fallback."
echo "The daemon is running. Confirm the agent health endpoint before treating this host as covered."
echo "Malware verdicts come from the bundled Tshell scanner and local rules."
echo "XProtect and Endpoint Security are not consulted for scanned-file verdicts."
echo "This package does not grant Full Disk Access or an Endpoint Security entitlement."

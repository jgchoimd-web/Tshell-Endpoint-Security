#!/bin/sh
set -eu

LABEL='com.tshell.agent'
HELPER_DIR='/Library/PrivilegedHelperTools'
HELPER_PATH='/Library/PrivilegedHelperTools/com.tshell.agent'
CONFIG_ROOT='/Library/Application Support/Tshell'
UI_ROOT='/Library/Application Support/Tshell/ui'
LOG_ROOT='/Library/Logs/Tshell'
PLIST_DIR='/Library/LaunchDaemons'
PLIST_PATH='/Library/LaunchDaemons/com.tshell.agent.plist'

usage() {
  echo "Usage: sudo $0 [--purge-data]" >&2
  exit 64
}

die() {
  echo "remove.sh: $*" >&2
  exit 1
}

refuse_symlink() {
  [ ! -L "$1" ] || die "refusing symlinked managed path: $1"
}

purge_fixed_tree() {
  purge_path=$1
  expected_path=$2

  [ "$purge_path" = "$expected_path" ] ||
    die "internal safety check rejected purge path: $purge_path"
  [ "$purge_path" != "/" ] ||
    die "refusing to purge the filesystem root"
  refuse_symlink "$purge_path"
  [ -e "$purge_path" ] || return 0

  purge_parent=$(dirname "$purge_path")
  canonical_parent=$(CDPATH= cd -P "$purge_parent" 2>/dev/null && pwd -P) ||
    die "cannot resolve purge parent: $purge_parent"
  [ "$canonical_parent" = "$purge_parent" ] ||
    die "refusing purge through a symlinked parent: $purge_parent"

  [ -d "$purge_path" ] ||
    die "purge target is not a directory: $purge_path"
  rm -rf "$purge_path"
}

[ "$(id -u)" -eq 0 ] || die "run this remover as root"

PURGE_DATA=0
case "$#" in
  0) ;;
  1)
    [ "$1" = "--purge-data" ] || usage
    PURGE_DATA=1
    ;;
  *) usage ;;
esac

if launchctl print "system/$LABEL" >/dev/null 2>&1; then
  launchctl bootout "system/$LABEL" ||
    die "could not stop the LaunchDaemon"
fi

purge_fixed_tree "$UI_ROOT" '/Library/Application Support/Tshell/ui'
refuse_symlink "$HELPER_PATH"
refuse_symlink "$HELPER_DIR"
refuse_symlink "$PLIST_PATH"
refuse_symlink "$PLIST_DIR"
rm -f "$HELPER_PATH"
rm -f "$PLIST_PATH"

if [ "$PURGE_DATA" -eq 1 ]; then
  purge_fixed_tree "$CONFIG_ROOT" '/Library/Application Support/Tshell'
  purge_fixed_tree "$LOG_ROOT" '/Library/Logs/Tshell'
  echo "Removed $LABEL and permanently purged its fixed data and log directories."
else
  echo "Removed $LABEL. Configuration, state, quarantine, and logs were preserved."
  echo "Run again with --purge-data only if permanent deletion is intended."
fi

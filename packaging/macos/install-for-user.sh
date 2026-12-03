#!/bin/sh
# Coriqo Shield (beta) - install for the signed-in user.
#
# Run by the installer package's postinstall as that user (never as root), or by
# hand. It needs Python 3.10 or newer on this Mac and a network connection (pip
# fetches Shield's one dependency, `cryptography`).
#
#   1. a private Python environment:   ~/.byoai/shield/app
#   2. Shield, from the wheel next to this script
#   3. start at login (launchd):        ~/Library/LaunchAgents/com.coriqo.shield.plist
#   4. the browser helper, so the Shield extension can pair on its own
#
# Everything goes to ~/.byoai/shield/installer.log. Remove with uninstall.sh.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
APP="$HOME/.byoai/shield/app"
LOG="$HOME/.byoai/shield/installer.log"
mkdir -p "$HOME/.byoai/shield"
exec >>"$LOG" 2>&1
echo "=== $(date) install for $(id -un)"

WHEEL=$(ls "$HERE"/byoai_runtime-*.whl 2>/dev/null | head -n 1)
if [ -z "$WHEEL" ]; then
  echo "error: no byoai_runtime wheel next to $0"
  exit 1
fi

# The first Python 3.10+ found, in the usual places a Mac has one.
PY=""
for c in \
  /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
  /opt/homebrew/bin/python3 /usr/local/bin/python3 \
  /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3.10 \
  /usr/bin/python3; do
  if [ -x "$c" ] && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    PY="$c"
    break
  fi
done
if [ -z "$PY" ]; then
  echo "error: Shield needs Python 3.10 or newer. Install it from https://www.python.org/downloads/macos/ and run the installer again."
  exit 2
fi
echo "python: $PY ($("$PY" -V 2>&1))"

# A fresh environment each install, so an upgrade never mixes versions.
rm -rf "$APP"
"$PY" -m venv "$APP"
"$APP/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade pip
# From the wheel's own folder, by a relative path: the install folder's name has a space,
# which pip would not take in a "path[extra]" requirement.
(cd "$(dirname "$WHEEL")" && "$APP/bin/python" -m pip install --quiet --disable-pip-version-check \
  "./$(basename "$WHEEL")[shield]")

# Start at login and now (replaces any earlier Shield login item for this user).
"$APP/bin/byoai-shield" --install-login-item
# Register the browser helper now as well (Shield also does this each time it starts).
"$APP/bin/byoai-shield" install-native-host || echo "note: browser helper not registered; Shield retries at start"

echo "done: http://127.0.0.1:17831/shield"

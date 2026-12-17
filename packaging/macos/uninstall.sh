#!/bin/sh
# Coriqo Shield (beta) - remove it for the signed-in user.
#
# Stops Shield, removes the login item, the browser helper and the private Python
# environment. Shield's record (~/.byoai/shield: ledger, seal chain, keys) is kept:
# it is evidence, and deleting it is the user's own decision.
#
#   sh "/Library/Application Support/Coriqo Shield/uninstall.sh"
set -u

APP="$HOME/.byoai/shield/app"
if [ -x "$APP/bin/byoai-shield" ]; then
  "$APP/bin/byoai-shield" --remove-login-item || true
  "$APP/bin/byoai-shield" install-native-host --uninstall || true
else
  launchctl bootout "gui/$(id -u)/com.coriqo.shield" 2>/dev/null || true
  rm -f "$HOME/Library/LaunchAgents/com.coriqo.shield.plist"
fi
rm -rf "$APP"
# The menu bar app (needs an administrator's password when it sits in /Applications).
osascript -e 'tell application "Coriqo Shield" to quit' 2>/dev/null || true
if [ -d "/Applications/Coriqo Shield.app" ]; then
  rm -rf "/Applications/Coriqo Shield.app" 2>/dev/null || echo "Remove /Applications/Coriqo Shield.app yourself (drag it to the Bin)."
fi
# Claude Code's hooks do nothing once Shield is gone; the file itself is the administrator's.
HOOKS="/Library/Application Support/ClaudeCode/managed-settings.d/50-coriqo-shield.json"
if [ -f "$HOOKS" ]; then
  rm -f "$HOOKS" 2>/dev/null || echo "An administrator can remove the last file with:  sudo rm \"$HOOKS\""
fi
echo "Coriqo Shield is removed. Its record is still in $HOME/.byoai/shield; delete that folder yourself if you no longer need it."

#!/bin/sh
# Remove the Coriqo Shield standalone package from this Mac (run as root, e.g. from Jamf).
#
#   sudo sh "/Library/Application Support/Coriqo Shield/uninstall.sh"
#
# Stops Shield for every signed-in user, removes the login items, the browser helper
# registration and the program. Each user's record (~/.byoai/shield: ledger, seal chain,
# keys) is kept: it is evidence, and deleting it is that user's decision.
set -u

DIR="/Library/Application Support/Coriqo Shield"
"$DIR/byoai-shield/byoai-shield" install-native-host --system --uninstall || true
"$DIR/byoai-shield/byoai-shield" hook claude-code --remove-managed || true
for uid in $(ps -axo uid=,comm= | awk '/loginwindow/ {print $1}' | sort -u); do
  launchctl bootout "gui/$uid/com.coriqo.shield" 2>/dev/null || true
  launchctl bootout "gui/$uid/com.coriqo.shield.enrol" 2>/dev/null || true
done
rm -f /Library/LaunchAgents/com.coriqo.shield.plist /Library/LaunchAgents/com.coriqo.shield.enrol.plist
rm -rf "$DIR/byoai-shield" "$DIR/uninstall.sh"
# The PATH link, only if it is ours.
case "$(readlink /usr/local/bin/byoai-shield 2>/dev/null)" in
  "$DIR/byoai-shield/"*) rm -f /usr/local/bin/byoai-shield ;;
esac
pkgutil --forget com.coriqo.shield.standalone >/dev/null 2>&1 || true
echo "Coriqo Shield is removed. Each user's record is still in ~/.byoai/shield."

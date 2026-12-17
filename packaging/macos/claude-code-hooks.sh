#!/bin/sh
# Claude Code's hooks for the per-user (beta) install, as a file of our own in its managed
# settings. Run as root by postinstall.
#
# Here the program sits in each user's home, where that user can change it, so root must not
# run it: this script writes the same file `byoai-shield hook claude-code --install-managed`
# would, with $HOME left for each user's own shell. It never replaces a file it did not
# write. A user without Shield gets a command that does nothing.
#
#   claude-code-hooks.sh [folder]     (the folder is for tests)
set -u

DIR="${1:-/Library/Application Support/ClaudeCode}"
DROP="$DIR/managed-settings.d"
FILE="$DROP/50-coriqo-shield.json"
skip() { echo "Coriqo Shield: Claude Code hooks not added: $1"; exit 1; }

# A policy that can't be read is the administrator's to fix; don't write next to it.
if [ -s "$DIR/managed-settings.json" ]; then
  plutil -convert json -o /dev/null "$DIR/managed-settings.json" >/dev/null 2>&1 \
    || skip "$DIR/managed-settings.json is not valid JSON; left as it is"
fi
for d in "$DIR" "$DROP"; do
  [ -e "$d" ] || [ -L "$d" ] || mkdir -m 755 "$d" || skip "cannot make $d"
  # Whoever can write here decides what runs in everyone's Claude Code.
  if [ -L "$d" ] || [ "$(stat -f %u "$d")" != "$(id -u)" ] || [ -n "$(find "$d" -prune -perm +022)" ]; then
    skip "$d is a link, or can be changed by someone other than its administrator"
  fi
done

TMP=$(mktemp "$DROP/.50-coriqo-shield.XXXXXX") || skip "cannot write to $DROP"
trap 'rm -f "$TMP"' EXIT
H='{"type": "command", "timeout": 10, "command": "p=\"$HOME/.byoai/shield/app/bin/byoai-shield\"; test ! -x \"$p\" || exec \"$p\" hook claude-code"}'
cat > "$TMP" <<EOF
{
  "hooks": {
    "SessionStart": [{"hooks": [$H]}],
    "UserPromptSubmit": [{"hooks": [$H]}],
    "PreToolUse": [{"matcher": "*", "hooks": [$H]}],
    "PostToolUse": [{"matcher": "*", "hooks": [$H]}]
  }
}
EOF
if [ -e "$FILE" ] || [ -L "$FILE" ]; then
  cmp -s "$TMP" "$FILE" && exit 0
  skip "$FILE already exists and is different; left as it is"
fi
chmod 644 "$TMP"
mv -f "$TMP" "$FILE" || skip "cannot write $FILE"
echo "Coriqo Shield: Claude Code hooks added"

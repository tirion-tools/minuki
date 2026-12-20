#!/usr/bin/env bash
set -euo pipefail

# User-scope installer for Minuki CLI, Minuki Clipboard Guard, systemd --user unit, and shell hooks.
# Requires zero root privileges.

BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$BIN_DIR" "$UNIT_DIR"

for bin in minuki minuki-guard; do
  if [ -f "./target/release/$bin" ]; then
    install -m 0755 "./target/release/$bin" "$BIN_DIR/$bin"
  elif [ -f "$SCRIPT_DIR/$bin" ]; then
    install -m 0755 "$SCRIPT_DIR/$bin" "$BIN_DIR/$bin"
  else
    echo "error: could not find $bin binary (run \`cargo build --release -p minuki-cli --features sandbox -p minuki-guard\` first)" >&2
    exit 1
  fi
done

install -m 0644 "$SCRIPT_DIR/minuki-guard.service" "$UNIT_DIR/minuki-guard.service"

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload || true
  systemctl --user enable --now minuki-guard.service || true
fi

"$BIN_DIR/minuki" install-hooks --bin "$BIN_DIR/minuki"
"$BIN_DIR/minuki" install-updater --mode check --bin "$BIN_DIR/minuki" || true

echo ""
echo "Minuki desktop protection installed into $BIN_DIR."
echo "Check guard status anytime with: minuki-guard status"
echo "Check for signed updates anytime with: minuki update --check"
echo "Restore a quarantined clip within 60s with: minuki-guard restore"

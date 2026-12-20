#!/usr/bin/env bash
set -euo pipefail

# Build a clean Debian/Ubuntu .deb package for Minuki CLI & Desktop Clipboard Guard.
# Usage: ./packaging/linux/build-deb.sh <version> <minuki-bin> <minuki-guard-bin> [out-dir]

if [ "$#" -lt 3 ]; then
  echo "usage: $0 <version> <minuki-bin> <minuki-guard-bin> [out-dir]" >&2
  exit 1
fi

VERSION="${1#v}"
MINUKI_BIN="$2"
GUARD_BIN="$3"
OUT_DIR="${4:-.}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_ROOT="$STAGE/minuki_${VERSION}_amd64"
mkdir -p \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/lib/systemd/user" \
  "$PKG_ROOT/usr/share/doc/minuki"

install -m 0755 "$MINUKI_BIN" "$PKG_ROOT/usr/bin/minuki"
install -m 0755 "$GUARD_BIN" "$PKG_ROOT/usr/bin/minuki-guard"

cat > "$PKG_ROOT/usr/lib/systemd/user/minuki-guard.service" <<'EOF'
[Unit]
Description=Minuki Clipboard Guard (local ClickFix & copy-paste malware protection)
Documentation=https://github.com/tirion-tools/minuki/blob/main/docs/desktop-guard.md
PartOf=graphical-session.target
After=graphical-session.target

[Service]
Type=simple
ExecStart=/usr/bin/minuki-guard run
Restart=on-failure
RestartSec=3

# Defense-in-depth hardening: minuki-guard needs zero network access and zero writes
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
MemoryMax=64M

[Install]
WantedBy=graphical-session.target
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/minuki-guard.service"

cat > "$PKG_ROOT/usr/lib/systemd/user/minuki-update.service" <<'EOF'
[Unit]
Description=Minuki Signed Release Update Check (sandboxed, notify-only)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/minuki update --check --notify
UnsetEnvironment=DISPLAY WAYLAND_DISPLAY XAUTHORITY
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=-%h/.local/bin
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/minuki-update.service"

cat > "$PKG_ROOT/usr/lib/systemd/user/minuki-update.timer" <<'EOF'
[Unit]
Description=Weekly Minuki Release Update Check

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
chmod 0644 "$PKG_ROOT/usr/lib/systemd/user/minuki-update.timer"

install -m 0644 "$REPO_ROOT/README.md" "$PKG_ROOT/usr/share/doc/minuki/README.md"
install -m 0644 "$REPO_ROOT/docs/desktop-guard.md" "$PKG_ROOT/usr/share/doc/minuki/desktop-guard.md"
install -m 0644 "$REPO_ROOT/LICENSE" "$PKG_ROOT/usr/share/doc/minuki/copyright"

INSTALLED_KB="$(du -sk "$PKG_ROOT/usr" | awk '{print $1}')"

cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: minuki
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Depends: libc6 (>= 2.31)
Recommends: libnotify-bin
Maintainer: Tirion <https://tirion.tools/minuki>
Homepage: https://tirion.tools/minuki
Description: Static command behavior engine and offline ClickFix desktop guard
 Minuki unfolds disguised copy-paste malware and ClickFix one-liners statically
 via tree-sitter and an effect/dataflow graph, backed by an air-gapped Wasm
 honey-sandbox. Includes the minuki CLI, shell Enter-key pre-exec hooks, and
 the offline minuki-guard desktop clipboard watcher.
EOF
chmod 0644 "$PKG_ROOT/DEBIAN/control"

cat > "$PKG_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
  # On package upgrades, gently reload the user's running minuki-guard service if present.
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    USER_UID="$(id -u "$SUDO_USER" 2>/dev/null || true)"
    if [ -n "$USER_UID" ] && [ -S "/run/user/${USER_UID}/bus" ]; then
      runuser -u "$SUDO_USER" -- env \
        "XDG_RUNTIME_DIR=/run/user/${USER_UID}" \
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${USER_UID}/bus" \
        systemctl --user daemon-reload >/dev/null 2>&1 || true
      runuser -u "$SUDO_USER" -- env \
        "XDG_RUNTIME_DIR=/run/user/${USER_UID}" \
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${USER_UID}/bus" \
        systemctl --user try-restart minuki-guard.service >/dev/null 2>&1 || true
    fi
  fi

  echo ""
  echo "Minuki installed (/usr/bin/minuki, /usr/bin/minuki-guard)."
  echo "Enable per-user desktop protection (run as your normal user, not root):"
  echo "  systemctl --user enable --now minuki-guard.service minuki-update.timer"
  echo "  minuki install-hooks --bin /usr/bin/minuki"
  echo ""
fi
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postinst"

cat > "$PKG_ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    USER_UID="$(id -u "$SUDO_USER" 2>/dev/null || true)"
    if [ -n "$USER_UID" ] && [ -S "/run/user/${USER_UID}/bus" ]; then
      runuser -u "$SUDO_USER" -- env \
        "XDG_RUNTIME_DIR=/run/user/${USER_UID}" \
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${USER_UID}/bus" \
        systemctl --user stop minuki-guard.service minuki-update.timer >/dev/null 2>&1 || true
    fi
  fi
fi
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/prerm"

mkdir -p "$OUT_DIR"
find "$PKG_ROOT" -type d -exec chmod 0755 {} +
OUT_DEB="$OUT_DIR/minuki_${VERSION}_amd64.deb"
dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_DEB"
echo "Built $OUT_DEB"

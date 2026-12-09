#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Installing KyberPipe desktop integrations..."

# 1. KDE Dolphin Service Menu
KIO_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/kio/servicemenus"
mkdir -p "$KIO_DIR"
cp "$SCRIPT_DIR/kyberpipe-send.desktop" "$KIO_DIR/"
echo "  [+] KDE Dolphin context menu installed to $KIO_DIR/kyberpipe-send.desktop"

# 2. GNOME Nautilus Python Extension
NAUTILUS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/nautilus-python/extensions"
mkdir -p "$NAUTILUS_DIR"
cp "$SCRIPT_DIR/kyberpipe-nautilus.py" "$NAUTILUS_DIR/"
echo "  [+] GNOME Nautilus extension installed to $NAUTILUS_DIR/kyberpipe-nautilus.py"

# 3. Systemd User Service
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$SYSTEMD_USER_DIR"
cp "$SCRIPT_DIR/kyberpiped.service" "$SYSTEMD_USER_DIR/"
echo "  [+] Systemd user service installed to $SYSTEMD_USER_DIR/kyberpiped.service"
echo "      To enable autostart, run: systemctl --user enable --now kyberpiped"

echo "Done! KyberPipe integrations installed."

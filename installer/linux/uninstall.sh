#!/usr/bin/env bash
# Uninstall Protector (does NOT delete user vault files)
set -euo pipefail

MODE="${1:---user}"

case "$MODE" in
  --user)
    BIN_DIR="$HOME/.local/bin"
    APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/share/applications"
    # correct XDG applications path
    APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
    MIME_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/mime/packages"
    DOC_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/doc/protector"
    ;;
  --system)
    if [[ "$(id -u)" -ne 0 ]]; then
      echo "error: --system requires root" >&2
      exit 1
    fi
    BIN_DIR="/usr/local/bin"
    APP_DIR="/usr/local/share/applications"
    MIME_DIR="/usr/local/share/mime/packages"
    DOC_DIR="/usr/local/share/doc/protector"
    ;;
  -h|--help)
    echo "Usage: $0 [--user|--system]"
    exit 0
    ;;
  *)
    echo "Unknown option: $MODE" >&2
    exit 1
    ;;
esac

echo "WARNING: Uninstall does not remove your vault files (*.protector)."
echo "Default vault location: ${XDG_DATA_HOME:-$HOME/.local/share}/protector/"
read -r -p "Continue uninstall? [y/N] " ans
case "$ans" in
  y|Y|yes|YES) ;;
  *) echo "Aborted."; exit 1 ;;
esac

rm -f "$BIN_DIR/protector" "$BIN_DIR/protector-gui"
rm -f "$APP_DIR/protector.desktop"
rm -f "$MIME_DIR/protector-mime.xml"
rm -rf "$DOC_DIR"

echo "Protector application files removed."
echo "Your encrypted vault data was left in place."

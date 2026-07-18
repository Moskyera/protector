#!/usr/bin/env bash
# Install Protector on Linux (user or system prefix)
set -euo pipefail

MODE="${1:---user}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Prefer staged layout next to this script (tarball), else repo staging
if [[ -x "$SCRIPT_DIR/bin/protector-gui" ]]; then
  SRC_BIN="$SCRIPT_DIR/bin"
  SRC_SHARE="$SCRIPT_DIR/share"
elif [[ -x "$SCRIPT_DIR/staging/bin/protector-gui" ]]; then
  SRC_BIN="$SCRIPT_DIR/staging/bin"
  SRC_SHARE="$SCRIPT_DIR/staging/share"
else
  echo "error: binaries not found. Run build.sh first or extract the release tarball." >&2
  exit 1
fi

case "$MODE" in
  --user)
    PREFIX="${XDG_DATA_HOME:-$HOME/.local}"
    BIN_DIR="$HOME/.local/bin"
    APP_DIR="$PREFIX/share/applications"
    MIME_DIR="$PREFIX/share/mime/packages"
    DOC_DIR="$PREFIX/share/doc/protector"
    ;;
  --system)
    if [[ "$(id -u)" -ne 0 ]]; then
      echo "error: --system requires root (sudo ./install.sh --system)" >&2
      exit 1
    fi
    BIN_DIR="/usr/local/bin"
    APP_DIR="/usr/local/share/applications"
    MIME_DIR="/usr/local/share/mime/packages"
    DOC_DIR="/usr/local/share/doc/protector"
    ;;
  -h|--help)
    echo "Usage: $0 [--user|--system]"
    echo "  --user    Install to ~/.local (default)"
    echo "  --system  Install to /usr/local (needs root)"
    exit 0
    ;;
  *)
    echo "Unknown option: $MODE" >&2
    exit 1
    ;;
esac

mkdir -p "$BIN_DIR" "$APP_DIR" "$MIME_DIR" "$DOC_DIR"
install -m 755 "$SRC_BIN/protector" "$BIN_DIR/protector"
install -m 755 "$SRC_BIN/protector-gui" "$BIN_DIR/protector-gui"

if [[ -f "$SRC_SHARE/applications/protector.desktop" ]]; then
  # Fix Exec= to absolute path for user installs outside PATH
  sed "s|^Exec=protector-gui|Exec=$BIN_DIR/protector-gui|" \
    "$SRC_SHARE/applications/protector.desktop" > "$APP_DIR/protector.desktop"
fi
if [[ -f "$SRC_SHARE/mime/packages/protector-mime.xml" ]]; then
  install -m 644 "$SRC_SHARE/mime/packages/protector-mime.xml" "$MIME_DIR/"
fi
if [[ -d "$SRC_SHARE/doc/protector" ]]; then
  cp -a "$SRC_SHARE/doc/protector/." "$DOC_DIR/" 2>/dev/null || true
fi

# Ensure ~/.local/bin is on PATH hint
if [[ "$MODE" == "--user" ]]; then
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *)
      echo "Note: add to shell profile if needed:"
      echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
      ;;
  esac
fi

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q "$APP_DIR" 2>/dev/null || true
fi
if command -v update-mime-database >/dev/null 2>&1; then
  MIME_BASE="$(dirname "$(dirname "$MIME_DIR")")"
  update-mime-database "$MIME_BASE" >/dev/null 2>&1 || true
fi

# XDG vault directory (empty placeholder)
VAULT_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/protector"
mkdir -p "$VAULT_DIR"
chmod 700 "$VAULT_DIR" 2>/dev/null || true

echo "Installed Protector:"
echo "  CLI:  $BIN_DIR/protector"
echo "  GUI:  $BIN_DIR/protector-gui"
echo "  Vault dir (default): $VAULT_DIR"
echo "Keep your *.protector backup when uninstalling — uninstall does not delete vaults."

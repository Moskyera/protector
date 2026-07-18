#!/usr/bin/env bash
# Build Protector for Linux: release binaries, tarball, optional .deb
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${PROTECTOR_VERSION:-0.1.0}"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) DEB_ARCH=amd64; PKG_ARCH=x86_64 ;;
  aarch64|arm64) DEB_ARCH=arm64; PKG_ARCH=aarch64 ;;
  *) DEB_ARCH="$ARCH"; PKG_ARCH="$ARCH" ;;
esac

DIST="$ROOT/installer/linux/dist"
STAGE="$ROOT/installer/linux/staging"
PREFIX_NAME="protector-${VERSION}-linux-${PKG_ARCH}"

echo "==> Building Protector ${VERSION} for Linux (${PKG_ARCH})"

# System deps hint (Ubuntu/Debian)
if ! pkg-config --exists xkbcommon 2>/dev/null; then
  echo "Note: GUI build may need: sudo apt install build-essential pkg-config libxkbcommon-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgtk-3-dev"
fi

cd "$ROOT"
cargo build --release -p protector-cli -p protector-gui

mkdir -p "$STAGE/bin" "$STAGE/share/applications" "$STAGE/share/mime/packages" "$STAGE/share/doc/protector" "$DIST"
cp -f "$ROOT/target/release/protector" "$STAGE/bin/"
cp -f "$ROOT/target/release/protector-gui" "$STAGE/bin/"
cp -f "$ROOT/installer/linux/protector.desktop" "$STAGE/share/applications/"
cp -f "$ROOT/installer/linux/protector-mime.xml" "$STAGE/share/mime/packages/"
cp -f "$ROOT/installer/LICENSE.txt" "$STAGE/share/doc/protector/LICENSE"
cp -f "$ROOT/README.md" "$STAGE/share/doc/protector/README.md" 2>/dev/null || true

cat > "$STAGE/share/doc/protector/INSTALL.txt" <<EOF
Protector ${VERSION} — Linux

Install (user):
  ./install.sh --user

Install (system):
  sudo ./install.sh --system

Default vault path (XDG):
  ~/.local/share/protector/vault.protector

Uninstall does NOT delete your .protector vault files.
EOF

# Bundle install/uninstall next to staged tree for tarball root
cp -f "$ROOT/installer/linux/install.sh" "$STAGE/"
cp -f "$ROOT/installer/linux/uninstall.sh" "$STAGE/"
chmod +x "$STAGE/bin/"* "$STAGE/install.sh" "$STAGE/uninstall.sh"

# Tarball
TARBALL="$DIST/${PREFIX_NAME}.tar.gz"
rm -f "$TARBALL"
tar -C "$STAGE" -czf "$TARBALL" .
echo "Created $TARBALL"

# Debian package
DEB_ROOT="$ROOT/installer/linux/deb-root"
rm -rf "$DEB_ROOT"
mkdir -p "$DEB_ROOT/DEBIAN" \
  "$DEB_ROOT/usr/bin" \
  "$DEB_ROOT/usr/share/applications" \
  "$DEB_ROOT/usr/share/mime/packages" \
  "$DEB_ROOT/usr/share/doc/protector"

cp -f "$STAGE/bin/protector" "$DEB_ROOT/usr/bin/"
cp -f "$STAGE/bin/protector-gui" "$DEB_ROOT/usr/bin/"
cp -f "$STAGE/share/applications/protector.desktop" "$DEB_ROOT/usr/share/applications/"
cp -f "$STAGE/share/mime/packages/protector-mime.xml" "$DEB_ROOT/usr/share/mime/packages/"
cp -f "$STAGE/share/doc/protector/"* "$DEB_ROOT/usr/share/doc/protector/"

# Installed-size in KiB
INSTALLED_SIZE=$(du -sk "$DEB_ROOT" | cut -f1)

cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: protector
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Protector <protector@localhost>
Installed-Size: ${INSTALLED_SIZE}
Depends: libxkbcommon0, libxcb1, libgtk-3-0
Homepage: https://github.com/protector/protector
Description: Quantum-resistant encrypted secret vault
 Protector is a local zero-knowledge vault for passwords, TOTP seeds,
 recovery codes, and BIP39 phrases. AES-256-GCM + Argon2id.
EOF

cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 755 "$DEB_ROOT/DEBIAN/postinst"

DEB_OUT="$DIST/protector_${VERSION}_${DEB_ARCH}.deb"
if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_OUT"
  echo "Created $DEB_OUT"
else
  echo "dpkg-deb not found — skipped .deb (tarball still available)"
fi

echo "==> Done. Artifacts in $DIST"
ls -la "$DIST"

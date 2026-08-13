#!/usr/bin/env bash
#
# Build, hash, and sign a Protector release reproducibly.
#
#   scripts/release.sh                    # build + manifest
#   scripts/release.sh keys/protector-release.key   # build + manifest + sign
#
# Anyone can run the build half of this and compare their SHA256SUMS against the
# published one. That is the point: a release nobody can independently rebuild is
# a release you have to take on trust.
#
# Requirements: the exact toolchain in rust-toolchain.toml (rustup installs it
# automatically), and a clean checkout.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$REPO_ROOT/dist"
SIGNING_KEY="${1:-}"

cd "$REPO_ROOT"

# --- reproducibility ---------------------------------------------------------
#
# Absolute paths leak into binaries through `file!()` in panic locations, both
# from this source tree and from every dependency under ~/.cargo. Without
# remapping, two people building identical source get different bytes, and the
# whole exercise proves nothing.
#
# `codegen-units = 1` and the pinned toolchain are set in Cargo.toml and
# rust-toolchain.toml; those matter just as much and are easy to forget.
CARGO_HOME_PATH="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="--remap-path-prefix=$REPO_ROOT=/protector --remap-path-prefix=$CARGO_HOME_PATH=/cargo"
# Incremental artifacts are per-machine and non-deterministic.
export CARGO_INCREMENTAL=0
# A fixed timestamp for anything that embeds one.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"

echo "Toolchain: $(rustc --version)"
echo "RUSTFLAGS: $RUSTFLAGS"
echo

# --- build -------------------------------------------------------------------

echo "Building release binaries…"
cargo build --release --locked -p protector-cli -p protector-gui -p protector-sign

rm -rf "$DIST"
mkdir -p "$DIST"

for name in protector protector-gui; do
  for candidate in "target/release/$name" "target/release/$name.exe"; do
    [ -f "$candidate" ] && cp "$candidate" "$DIST/"
  done
done

# --- provenance --------------------------------------------------------------

echo "Recording build provenance…"
{
  echo "toolchain: $(rustc --version)"
  echo "cargo:     $(cargo --version)"
  echo "commit:    $(git rev-parse HEAD 2>/dev/null || echo 'not a git checkout')"
  echo "dirty:     $(test -n "$(git status --porcelain 2>/dev/null)" && echo yes || echo no)"
  echo "rustflags: $RUSTFLAGS"
} > "$DIST/BUILDINFO"

echo "Generating SBOM…"
"$REPO_ROOT/target/release/protector-sign" sbom --out "$DIST/sbom.cdx.json"

# --- hash and sign -----------------------------------------------------------

echo "Hashing artifacts…"
"$REPO_ROOT/target/release/protector-sign" manifest --dir "$DIST"

if [ -n "$SIGNING_KEY" ]; then
  echo "Signing manifest…"
  "$REPO_ROOT/target/release/protector-sign" sign --key "$SIGNING_KEY" --manifest "$DIST/SHA256SUMS"
  echo
  echo "Release ready in $DIST: publish SHA256SUMS and SHA256SUMS.sig alongside it."
else
  echo
  echo "Built and hashed, NOT signed (no key given)."
  echo "Compare $DIST/SHA256SUMS against the published one to verify a release."
fi

#!/usr/bin/env bash
# Packs the .deb just built again with xz: over a quarter smaller than the gzip Tauri uses, and dpkg reads both.
#
#   ./scripts/repack-deb.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(node -p "require('$ROOT/src-tauri/tauri.conf.json').version")"

for deb in "$ROOT"/src-tauri/target/release/bundle/deb/*_"$VERSION"_*.deb; do
  [[ -f "$deb" ]] || continue
  # Beside the build and not in /tmp, which may be small.
  work="$(mktemp -d "$ROOT/src-tauri/target/repack.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  dpkg-deb -R "$deb" "$work/tree"
  dpkg-deb -Zxz -z9 --root-owner-group -b "$work/tree" "$work/packed.deb" >/dev/null
  mv "$work/packed.deb" "$deb"
  rm -rf "$work"
  echo "$(basename "$deb"): $(( $(stat -c%s "$deb") / 1024 )) KB"
done

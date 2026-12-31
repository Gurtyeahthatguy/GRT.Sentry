#!/usr/bin/env bash
# Builds the release binary twice, in two target folders, and fails if the two differ by a byte.
#
#   ./scripts/check-reproducible.sh [scratch folder]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${1:-$(mktemp -d)}"
cd "$HERE"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
for n in a b; do
  echo "== build $n"
  # The target folder lands in the binary through build scripts, so both builds call it /target; the last match wins.
  # Paths may hold spaces, so the flags go one per field of the encoded form.
  CARGO_ENCODED_RUSTFLAGS="$(printf '%s\x1f' "--remap-path-prefix=$HOME=/redacted" "--remap-path-prefix=$HERE=/build" "--remap-path-prefix=$WORK/$n=/target" | sed 's/\x1f$//')" \
    CARGO_TARGET_DIR="$WORK/$n" npx tauri build --no-bundle >"$WORK/$n.log" 2>&1 || { tail -20 "$WORK/$n.log"; exit 1; }
done

A="$WORK/a/release/grt-sentry"
B="$WORK/b/release/grt-sentry"
sha256sum "$A" "$B"
if cmp -s "$A" "$B"; then
  echo "The two builds are the same."
else
  echo "The two builds differ; first bytes that differ:" >&2
  cmp -l "$A" "$B" | head -5 >&2
  exit 1
fi

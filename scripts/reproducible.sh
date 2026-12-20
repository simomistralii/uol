#!/usr/bin/env bash
# Build the same tree twice, in separate target directories, with paths remapped
# so the absolute build directory cannot leak into the binary, and compare the
# two binaries. Prints REPRODUCIBLE or the differing hashes.
set -euo pipefail
cd "$(dirname "$0")/.."
PATH="$HOME/.cargo/bin:$PATH"

export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1700000000}
FLAGS="--remap-path-prefix=$PWD=/build/uol --remap-path-prefix=$HOME/.cargo=/cargo"

echo "build 1"
CARGO_TARGET_DIR=/tmp/uol-repro-1 RUSTFLAGS="$FLAGS" cargo build --release --locked --quiet
echo "build 2"
CARGO_TARGET_DIR=/tmp/uol-repro-2 RUSTFLAGS="$FLAGS" cargo build --release --locked --quiet

A=$(sha256sum /tmp/uol-repro-1/release/uol | cut -d' ' -f1)
B=$(sha256sum /tmp/uol-repro-2/release/uol | cut -d' ' -f1)
echo "build 1: $A"
echo "build 2: $B"
if [ "$A" = "$B" ]; then
  echo "REPRODUCIBLE"
else
  echo "NOT REPRODUCIBLE"
  exit 1
fi

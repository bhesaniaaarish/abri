#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
#
# Reproducible-build check: builds the release twice from two copies of the source tree in
# different directories, with separate target directories, and compares the SHA-256 of the
# command line binary and of the C libraries (shared and static). Exit status 1 on any
# difference. Usage: scripts/reproducible.sh [WORKDIR]
#
# Paths are made irrelevant with --remap-path-prefix for the source tree and the Cargo home,
# timestamps with SOURCE_DATE_EPOCH, and the linker build identifier is derived from the
# content (the default for GNU ld with --build-id=sha1).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${1:-$(mktemp -d)}"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765584000}"
export CARGO_INCREMENTAL=0
ARTIFACTS=(abri libabri_ffi.so libabri_ffi.a)

build() {
  local dir="$1"
  mkdir -p "$dir"
  # Copy the tree without build output or version control metadata.
  tar -C "$ROOT" --exclude=./target --exclude=./.git --exclude=./fuzz/target -cf - . | tar -C "$dir" -xf -
  (
    cd "$dir"
    RUSTFLAGS="--remap-path-prefix=$dir=/abri --remap-path-prefix=$CARGO_HOME_DIR=/cargo -C link-arg=-Wl,--build-id=sha1 ${EXTRA_RUSTFLAGS:-}" \
      cargo build --release --locked --workspace --target-dir "$dir/target"
  )
}

build "$WORK/a"
build "$WORK/b/deeper/path"

status=0
for name in "${ARTIFACTS[@]}"; do
  a="$WORK/a/target/release/$name"
  b="$WORK/b/deeper/path/target/release/$name"
  if [[ ! -f "$a" || ! -f "$b" ]]; then
    echo "missing artifact: $name"
    status=1
    continue
  fi
  ha="$(sha256sum "$a" | cut -d' ' -f1)"
  hb="$(sha256sum "$b" | cut -d' ' -f1)"
  if [[ "$ha" == "$hb" ]]; then
    echo "reproducible  $ha  $name"
  else
    echo "DIFFERENT     $ha  $hb  $name"
    status=1
  fi
done
exit "$status"

#!/usr/bin/env bash
set -euo pipefail
WORK="${WORKDIR:-/work/axis_s1}"
export PATH="/usr/local/cargo/bin:$PATH"
mkdir -p "$WORK/service"
if ! diff -qr "$WORK/scripts/payload/service/src" "$WORK/service/src" >/dev/null 2>&1; then
  rm -rf "$WORK/service/src"
  cp -a "$WORK/scripts/payload/service/src" "$WORK/service/src"
  touch "$WORK/service/src/main.rs"
fi
if ! cmp -s "$WORK/scripts/payload/service/Cargo.toml" "$WORK/service/Cargo.toml"; then
  cp "$WORK/scripts/payload/service/Cargo.toml" "$WORK/service/Cargo.toml"
fi
FC123_FORCE_BUILD=1 bash "$WORK/scripts/stack_up.sh" --reset

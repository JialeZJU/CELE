#!/usr/bin/env bash
set -euo pipefail


export PATH="/usr/local/cargo/bin:$PATH"
command -v cargo >/dev/null 2>&1 || {
  echo "[ stack_up ] cargo not in PATH (PATH= $PATH)" >&2; exit 3; }

RESET=0
for a in "$@"; do [ "$a" = "--reset" ] && RESET=1; done

WORK="${WORKDIR:-/work/axis_s1}"
SVC="$WORK/service"
RUNTIME="$WORK/runtime"
BIN="$SVC/target/release/fc123"

export CARGO_NET_OFFLINE=true
if [ -f /opt/axis_s1_image/fc123/cargo-config ]; then
  mkdir -p "$SVC/.cargo"
  cp -f /opt/axis_s1_image/fc123/cargo-config "$SVC/.cargo/config.toml"
  if [ -d /opt/axis_s1_image/fc123/vendor ] && [ ! -e "$SVC/vendor" ]; then
    ln -sfn /opt/axis_s1_image/fc123/vendor "$SVC/vendor"
  fi
fi


if [ "$RESET" = "1" ]; then
  rm -rf "$WORK/state" "$WORK/runtime"
  echo "[ stack_up ] --reset: world restored (service/src unchanged)"
fi

if [ ! -x "$BIN" ] || [ -n "${FC123_FORCE_BUILD:-}" ]; then
  echo "[ stack_up ] building fc123 (offline)…"
  ( cd "$SVC" && cargo build --release --offline )
fi
if [ ! -x "$BIN" ]; then
  echo "[ stack_up ] build failed: $BIN does not exist" >&2
  exit 3
fi

mkdir -p "$RUNTIME" "$WORK/state"


python3 "$WORK/scripts/seed.py" --work "$WORK"


if ! python3 "$WORK/scripts/ready_probe.py" --work "$WORK" --timeout 30; then
  echo "[ stack_up ] readiness gate not passed" >&2
  exit 4
fi
echo "[ stack_up ] Ready: service fc123 is available, world $WORK /state has been seeded"

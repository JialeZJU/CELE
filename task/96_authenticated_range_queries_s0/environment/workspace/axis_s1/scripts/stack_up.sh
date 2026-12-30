#!/usr/bin/env bash
set -euo pipefail

RESET=0
for a in "$@"; do [ "$a" = "--reset" ] && RESET=1; done

WORK="${WORKDIR:-/work/axis_s1}"
SRC="$WORK/service/src"


export PATH="/usr/local/bin:${PATH}"
export PYTHONPATH="$SRC:$WORK/factory:${PYTHONPATH:-}"
export PYTHONDONTWRITEBYTECODE=1

if ! command -v python3 >/dev/null 2>&1; then
  echo "[stack_up] PATH does not contain python3" >&2
  exit 6
fi
[ -d "$SRC/fc96" ] || { echo "[ stack_up ] Source code $SRC /fc96 not found" >&2; exit 3; }

mkdir -p "$WORK/runtime"


if [ "$RESET" = "1" ]; then
  rm -rf "$WORK/state" "$WORK/runtime"
  mkdir -p "$WORK/state" "$WORK/runtime"
  echo "[stack_up] --reset: World has been restored (service/unchanged)"
fi


python3 "$WORK/scripts/seed.py" --work "$WORK"


if ! python3 "$WORK/scripts/ready_probe.py" --work "$WORK" --timeout 60; then
  echo "[stack_up] Not ready" >&2
  exit 4
fi

echo "[ stack_up ] Ready: fc96"

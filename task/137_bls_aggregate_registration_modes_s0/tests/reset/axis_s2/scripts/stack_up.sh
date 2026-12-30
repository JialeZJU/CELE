#!/usr/bin/env bash
set -euo pipefail

WORK="${WORKDIR:-/work/axis_s2}"
: "${WORK:=/work/axis_s2}"


export PATH="/usr/local/bin:/usr/bin:/bin:${PATH}"
export PYTHONPATH="${WORK}/service/src:${PYTHONPATH:-}"

for a in "$@"; do
  case "$a" in
    --reset) : ;;
    *) echo "stack_up: unknown parameter $a" >&2; exit 2 ;;
  esac
done

rm -rf "$WORK/state"
mkdir -p "$WORK/state"

python3 "$WORK/scripts/seed.py" --work "$WORK" >/dev/null
python3 "$WORK/scripts/ready_probe.py" --work "$WORK"

echo "stack_up: world ready (work=$WORK)"

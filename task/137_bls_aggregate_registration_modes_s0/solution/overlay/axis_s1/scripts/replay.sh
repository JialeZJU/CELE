#!/usr/bin/env bash
set -euo pipefail
WORK="${WORKDIR:-/work/axis_s1}"
export PATH="/usr/local/bin:/usr/bin:/bin:${PATH}"
export PYTHONPATH="${WORK}/service/src:${PYTHONPATH:-}"
rm -rf "$WORK/service"
cp -a "$WORK/scripts/payload/service" "$WORK/service"
bash "$WORK/scripts/stack_up.sh" --reset

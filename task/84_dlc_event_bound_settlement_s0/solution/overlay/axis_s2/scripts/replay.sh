#!/usr/bin/env bash
set -euo pipefail
WORK="${WORKDIR:-/work/axis_s2}"
export PATH="/usr/local/bin:${PATH}"
rm -rf "$WORK/service"
cp -a "$WORK/scripts/payload/service" "$WORK/service"
bash "$WORK/scripts/stack_up.sh" --reset

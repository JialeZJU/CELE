#!/usr/bin/env bash
set -euo pipefail

WORK="${WORKDIR:-/work/axis_s1}"


rm -rf "$WORK/service/src"
cp -a "$WORK/scripts/payload/src" "$WORK/service/src"


bash "$WORK/scripts/stack_up.sh" --reset



#!/usr/bin/env bash
set -euo pipefail
axis="${1:-}"
if [[ "$axis" != "s1" && "$axis" != "s2" ]]; then
  test -x /bin/bash
  test -f /work/axis_s1/scripts/boot.sh
  test -f /work/axis_s2/scripts/boot.sh
  exit 0
fi
shift
if [[ $# -eq 0 ]]; then set -- --reset; fi
if [[ "$axis" == "s1" ]]; then
  cd /work/axis_s1
  exec bash /work/scripts/run_axis.sh s1 bash "scripts/boot.sh" "$@"
else
  cd /work/axis_s2
  exec bash /work/scripts/run_axis.sh s2 bash "scripts/boot.sh" "$@"
fi

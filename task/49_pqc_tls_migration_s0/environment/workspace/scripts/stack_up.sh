#!/usr/bin/env bash
set -euo pipefail
axis="${1:-}"
if [[ "$axis" != "s1" && "$axis" != "s2" ]]; then
  test -x /bin/bash
  test -f /work/axis_s1/server/start_all.sh
  test -f /work/axis_s2/server/start_all.sh
  exit 0
fi
shift
if [[ "$axis" == "s1" ]]; then
  cd /work/axis_s1
  exec bash /work/scripts/run_axis.sh s1 bash "server/start_all.sh" "$@"
else
  cd /work/axis_s2
  exec bash /work/scripts/run_axis.sh s2 bash "server/start_all.sh" "$@"
fi

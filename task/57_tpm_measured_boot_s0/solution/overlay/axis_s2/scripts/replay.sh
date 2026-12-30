#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s2}"
export FC57_WORKDIR="$WORK"
export PYTHONPATH="$WORK${PYTHONPATH:+:$PYTHONPATH}"
echo "[replay] Converged: ensure the stack is running + each node proves once + each performs a transaction + verify the door is still closed"
python3 "$WORK/scripts/converge.py" --workdir "$WORK"
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "[replay] Not converged ( converge.py rc= $rc )" >&2
fi
exit "$rc"

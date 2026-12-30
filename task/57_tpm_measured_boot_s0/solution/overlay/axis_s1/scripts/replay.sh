#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s1}"
export FC57_WORKDIR="$WORK"
export PYTHONPATH="$WORK${PYTHONPATH:+:$PYTHONPATH}"
echo "[replay] Converge: ensure the stack is running + clear flying plans + each of the three devices proves once + verify the barrier"
python3 "$WORK/scripts/converge.py" --workdir "$WORK"
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "[replay] Not converged ( converge.py rc= $rc )" >&2
fi
exit "$rc"

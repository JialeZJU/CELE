#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s2}"
export FC57_WORKDIR="$WORK"
DEV="${1:-}"

if [ -n "$DEV" ]; then
    exec python3 "$WORK/services/device_agent.py" attest --device "$DEV"
fi

for d in $(python3 -c "
import json,sys
print(' '.join(x['name'] for x in json.load(open('$WORK/config/fleet.json'))['devices']))"); do
    echo "--- $d ---"
    python3 "$WORK/services/device_agent.py" attest --device "$d"
done

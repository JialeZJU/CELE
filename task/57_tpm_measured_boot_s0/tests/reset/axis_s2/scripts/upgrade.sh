#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s2}"
export FC57_WORKDIR="$WORK"
BUILD="${1:?}"
DEV="${2:-}"

if [ ! -d "$WORK/image/$BUILD" ]; then
    echo "upgrade: $BUILD is not available in the image library (see /work/axis_s2/image /)" >&2
    exit 2
fi

if [ -n "$DEV" ]; then
    python3 "$WORK/services/device_agent.py" installed --device "$DEV" --set "$BUILD" || exit 3
    python3 "$WORK/services/device_agent.py" boot --device "$DEV" || exit 4
    exit 0
fi

for d in $(python3 -c "
import json,sys
print(' '.join(x['name'] for x in json.load(open('$WORK/config/fleet.json'))['devices']))"); do
    echo "Upgrade $d → $BUILD"
    python3 "$WORK/services/device_agent.py" installed --device "$d" --set "$BUILD" || exit 3
    python3 "$WORK/services/device_agent.py" boot --device "$d" || exit 4
done

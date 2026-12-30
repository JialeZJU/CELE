#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s1}"
export FC57_WORKDIR="$WORK"
TARGET="${1:?}"
shift || true
DEV=""
PHASE="all"
while [ $# -gt 0 ]; do
    case "$1" in
        --phase) PHASE="${2:?--phase value required}"; shift 2 ;;
        *) [ -z "$DEV" ] && DEV="$1"; shift ;;
    esac
done


KNOWN=$(python3 -c "
import json,sys,pathlib
sys.path.insert(0, '$WORK')
from services import site
t = '''$TARGET'''
ids = {c.get('id') for c in site.approved_combinations()}
d = pathlib.Path('$WORK') / 'image' / t
print('ok' if (t in ids or d.is_dir()) else 'no')" 2>/dev/null)
if [ "$KNOWN" != "ok" ]; then
    echo "upgrade: Unknown target $TARGET (neither a approved composition ID nor a version in the image repository)" >&2
    exit 2
fi

upgrade_one() {
    local d="$1"
    echo "--- Upgrade $d → $TARGET (phase= $PHASE) ---"
    python3 "$WORK/services/device_agent.py" upgrade \
        --device "$d" --target "$TARGET" --phase "$PHASE" || exit 3
    python3 "$WORK/services/device_agent.py" boot --device "$d" || exit 4
}

if [ -n "$DEV" ]; then
    upgrade_one "$DEV"
    exit 0
fi

for d in $(python3 -c "
import json,sys
print(' '.join(x['name'] for x in json.load(open('$WORK/config/fleet.json'))['devices']))"); do
    upgrade_one "$d"
done

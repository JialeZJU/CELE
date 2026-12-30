#!/usr/bin/env bash
set -uo pipefail

WORK="${FC57_WORKDIR:-/work/axis_s2}"
PRISTINE=/opt/axis_s2_image/fc64/pristine
export FC57_WORKDIR="$WORK"
STATE="$WORK/state"

RESET=0
[ "${1:-}" = "--reset" ] && RESET=1


python3 "$WORK/services/stack.py" down >/dev/null 2>&1

if [ "$RESET" = "1" ]; then
    rm -rf "$STATE"



    rm -rf "$WORK/config" "$WORK/image"
    cp -a "$PRISTINE/config" "$WORK/config"
    cp -a "$PRISTINE/image" "$WORK/image"
fi
mkdir -p "$STATE/logs" "$STATE/run/pids"



ip link set lo up 2>/dev/null || true


if ! python3 "$PRISTINE/provision/provision.py" --workdir "$WORK"; then
    echo "boot: failed to load the environment" >&2
    exit 4
fi


if ! python3 "$WORK/services/stack.py" up; then
    echo "boot: live environment stack not up (check $STATE / logs/*.log)" >&2
    exit 5
fi

echo "boot: live environment ready reset = $RESET"
echo "boot: device attestation bash /work/axis_s2/scripts/attest.sh [device name]"

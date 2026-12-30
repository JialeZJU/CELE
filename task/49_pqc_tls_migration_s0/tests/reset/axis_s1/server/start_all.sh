#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s1}"
mkdir -p "$ROOT/state" "$ROOT/business" "$ROOT/logs"


ip link set lo up 2>/dev/null || true


if [ ! -f "$ROOT/state/tickets.db" ]; then
    python3 "$ROOT/server/factory_state.py" "$ROOT" || \
        echo "warn: factory_state.py failed"
fi

echo "== entrances =="
for e in $(python3 - "$ROOT" <<'PY'
import json, sys
print(" ".join(json.load(open(f"{sys.argv[1]}/config/policy.json",
                             encoding="utf-8"))["entrances"]))
PY
); do
    sh "$ROOT/server/entrance_up.sh" "$e" || echo "  (entrance $e is NOT serving)"
done

echo "== gateways =="
for g in $(python3 - "$ROOT" <<'PY'
import json, sys
print(" ".join(json.load(open(f"{sys.argv[1]}/config/policy.json",
                             encoding="utf-8"))["gateways"]))
PY
); do
    cfg=$(python3 - "$ROOT" "$g" <<'PY'
import json, sys
pol = json.load(open(f"{sys.argv[1]}/config/policy.json", encoding="utf-8"))
print(pol["gateways"][sys.argv[2]]["config"])
PY
)
    if pgrep -f "gw.py --config $ROOT/$cfg" >/dev/null 2>&1; then
        echo "  gw $g already running"
    else




        nohup python3 "$ROOT/gateway/gw.py" --config "$ROOT/$cfg" \
            >> "$ROOT/state/gw-$g.stderr.log" 2>&1 &
        echo "  gw $g started ($cfg)"
    fi
done

echo "== fleet controller =="
if pgrep -f "fleet/controller.py" >/dev/null 2>&1; then
    echo "  controller already running"
else
    nohup python3 "$ROOT/fleet/controller.py" >> "$ROOT/state/fleet.log" 2>&1 &
    echo "  controller started"
fi

sleep 1
echo "== listeners =="
ss -ltn 2>/dev/null | grep -E ':(8443|8444|8445|9443|9444|9445)\b' || \
    echo "  (none of 8443/8444/8445/9443/9444/9445 are listening)"

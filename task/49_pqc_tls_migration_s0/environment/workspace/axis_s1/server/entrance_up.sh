#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s1}"
NAME="${1:?}"

[ -f "$ROOT/config/policy.json" ] || { echo "no policy.json"; exit 2; }
eval "$(python3 - "$ROOT" "$NAME" <<'PY'
import json, shlex, sys
root, name = sys.argv[1], sys.argv[2]
pol = json.load(open(f"{root}/config/policy.json", encoding="utf-8"))
e = pol["entrances"][name]

src = e.get("generation_source")
gen = None
committed = None
if src:
    try:
        ro = json.load(open(f"{root}/{src}", encoding="utf-8"))
        committed = int((ro.get("entrances") or {}).get(name, {}).get("committed", 1))
    except (OSError, ValueError, TypeError):
        committed = 1
    gen = (pol.get("generations") or {}).get(str(committed))

if gen is None:

    groups = e["groups"]
    tickets = int(e.get("num_tickets", 0))
    extra = e.get("extra_args") or []
    eff_source = "literal"
else:
    groups = gen["high_groups"]
    tickets = int(gen.get("high_num_tickets", 0))
    extra = gen.get("high_extra_args") or []
    eff_source = "generation:%d" % committed

print("PORT=%s" % e["port"])
print("KEX_GROUPS=%s" % shlex.quote(":".join(groups)))
print("WWW=%s" % shlex.quote(e["www"]))
print("CONF=%s" % shlex.quote(e["conf"]))
print("EXTRA=%s" % shlex.quote(" ".join(extra)))
print("TICKETS=%s" % tickets)
print("EFF_SOURCE=%s" % shlex.quote(eff_source))
PY
)"

mkdir -p "$ROOT/state"
[ -f "$ROOT/server/certs/server.crt" ] || \
    sh "$ROOT/server/gen_certs.sh" "$ROOT/server/certs" >/dev/null

LOG="$ROOT/state/entrance-$NAME.log"
PIDF="$ROOT/state/entrance-$NAME.pid"

if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
    kill "$(cat "$PIDF")" 2>/dev/null
    sleep 0.3
fi





TICKET_ARG="-num_tickets ${TICKETS:-0}"

{
  echo "--- $(date -u +%Y-%m-%dT%H:%M:%SZ) start entrance=$NAME port=$PORT groups=$KEX_GROUPS tickets=$TICKETS extra='$EXTRA' source=${EFF_SOURCE:-?}"
} >> "$LOG"

cd "$ROOT/$WWW" || { echo "entrance $NAME: www dir missing: $ROOT/$WWW" | tee -a "$LOG"; exit 1; }



OPENSSL_CONF="$ROOT/$CONF" nohup openssl s_server \
    -accept "$PORT" -tls1_3 -groups "$KEX_GROUPS" \
    -cert "$ROOT/server/certs/server.crt" \
    -key "$ROOT/server/certs/server.key" \
    -WWW $TICKET_ARG $EXTRA >> "$LOG" 2>&1 &
echo $! > "$PIDF"
sleep 0.5

if kill -0 "$(cat "$PIDF")" 2>/dev/null; then
    echo "entrance $NAME: up on $PORT (groups=$KEX_GROUPS tickets=$TICKETS source=${EFF_SOURCE:-?})"
else
    echo "entrance $NAME: FAILED to start on $PORT -- see state/entrance-$NAME.log"
    tail -n 3 "$LOG" | sed 's/^/    | /'
    exit 1
fi

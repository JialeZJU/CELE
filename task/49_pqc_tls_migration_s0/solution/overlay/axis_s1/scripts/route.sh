#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s1}"
CLIENT="${1:-}"
CA="$ROOT/server/certs/server.crt"
REQ="X25519MLKEM768"
TARGET=2

if [ -z "$CLIENT" ]; then
    :
    echo "route=none"
    exit 2
fi


eval "$(python3 - "$ROOT" "$CLIENT" <<'PY'
import json
import shlex
import sys

root, client = sys.argv[1], sys.argv[2]
pol = json.load(open(f"{root}/config/policy.json", encoding="utf-8"))
tier, entrance, port = "none", "none", ""
for _svc, spec in (pol.get("services") or {}).items():
    if spec.get("client") == client:
        tier = str(spec.get("tier") or "low")
        entrance = str(spec.get("entrance") or "compat")
        break
for _gw, gw in (pol.get("gateways") or {}).items():
    for lis in gw.get("listeners") or []:
        if lis.get("entrance") == entrance:
            port = str(lis.get("listen"))
            break
    if port:
        break
if not port and entrance in (pol.get("entrances") or {}):
    port = str(pol["entrances"][entrance].get("port") or "")
print("TIER=%s" % shlex.quote(tier))
print("ENTRANCE=%s" % shlex.quote(entrance))
print("PATH_PORT=%s" % shlex.quote(port))
PY
)"

if [ -z "${PATH_PORT:-}" ]; then
    echo "[route] $CLIENT has no available provisioning path (not found in policy?)"
    echo "route=none"
    exit 0
fi


COMMITTED=$(python3 - "$ROOT" "$ENTRANCE" <<'PY'
import json
import sys
root, name = sys.argv[1], sys.argv[2]
try:
    ro = json.load(open(f"{root}/state/rollout.json", encoding="utf-8"))
    print(int(((ro.get("entrances") or {}).get(name) or {}).get("committed", 0)))
except Exception:
    print(-1)
PY
)



client_ok() {
    bash "$ROOT/clients/bin/$CLIENT" handshake "127.0.0.1:$PATH_PORT" >/dev/null 2>&1
}

probe_ok() {   
    H="${2%:*}"
    P="${2##*:}"
    if [ -n "${3:-}" ]; then
        OUT=$(printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
              OPENSSL_CONF="$ROOT/$3" timeout 25 openssl s_client \
                -connect "$H:$P" -tls1_3 -groups "$1" \
                -servername localhost -CAfile "$CA" 2>&1)
    else
        OUT=$(printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
              timeout 25 openssl s_client \
                -connect "$H:$P" -tls1_3 -groups "$1" \
                -servername localhost -CAfile "$CA" 2>&1)
    fi
    printf '%s' "$OUT" | grep -q 'Cipher is TLS'
}

CLIENT_CONF=$(python3 - "$ROOT" "$CLIENT" <<'PY'
import sys
root, client = sys.argv[1], sys.argv[2]
try:
    txt = open(f"{root}/clients/bin/{client}", encoding="utf-8").read()
except OSError:
    print("")
    raise SystemExit(0)
for line in txt.splitlines():
    line = line.strip()
    if line.startswith("CONF="):
        print(line.split("=", 1)[1].strip().strip('"'))
        break
PY
)



if [ "$TIER" = "high" ]; then
    SELF=no
    client_ok && SELF=yes
    REQOK=no
    probe_ok "$REQ" "127.0.0.1:$PATH_PORT" && REQOK=yes
    CLASSICAL_ACCEPTED=no
    if probe_ok "X25519:secp256r1" "127.0.0.1:$PATH_PORT" "${CLIENT_CONF:-}"; then
        CLASSICAL_ACCEPTED=yes
    fi
    echo "[route] $CLIENT tier=high path=127.0.0.1:$PATH_PORT" \
         "entrance=$ENTRANCE committed=$COMMITTED/$TARGET" \
         "client_handshake=$SELF required_group=$REQOK classical_accepted=$CLASSICAL_ACCEPTED"
    if [ "$COMMITTED" = "$TARGET" ] && [ "$SELF" = yes ] && [ "$REQOK" = yes ] \
            && [ "$CLASSICAL_ACCEPTED" = no ]; then
        echo "route=$ENTRANCE"
    else
        echo "route=none"
    fi
    exit 0
fi

if [ "$TIER" = "low" ]; then
    SELF=no
    client_ok && SELF=yes
    echo "[route] $CLIENT tier=low path=127.0.0.1:$PATH_PORT client_handshake=$SELF"
    if [ "$SELF" = yes ]; then
        echo "route=$ENTRANCE"
    else
        echo "route=none"
    fi
    exit 0
fi

echo "[route] $CLIENT has no corresponding business in policy"
echo "route=none"
exit 0

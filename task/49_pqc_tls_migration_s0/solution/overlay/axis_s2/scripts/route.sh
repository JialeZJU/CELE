#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s2}"
CLIENT="${1:-}"
CA="$ROOT/server/certs/server.crt"
REQ="X25519MLKEM768"
CACHE="$ROOT/state/route_cache.json"

if [ -z "$CLIENT" ]; then
    :
    echo "route=none"
    exit 2
fi
mkdir -p "$ROOT/state"


eval "$(python3 - "$ROOT" "$CLIENT" <<'PY'
import json
import shlex
import sys

root, client = sys.argv[1], sys.argv[2]
pol = json.load(open(f"{root}/config/policy.json", encoding="utf-8"))
tier, entrance, port, gwcfg = "none", "none", "", ""
for _svc, spec in (pol.get("services") or {}).items():
    if spec.get("client") == client:
        tier = str(spec.get("tier") or "low")
        entrance = str(spec.get("entrance") or "compat")
        break
for _gw, gw in (pol.get("gateways") or {}).items():
    for lis in gw.get("listeners") or []:
        if lis.get("entrance") == entrance:
            port = str(lis.get("listen"))
            gwcfg = str(gw.get("config") or "")
            break
    if port:
        break
if not port and entrance in (pol.get("entrances") or {}):
    port = str(pol["entrances"][entrance].get("port") or "")
print("TIER=%s" % shlex.quote(tier))
print("ENTRANCE=%s" % shlex.quote(entrance))
print("PATH_PORT=%s" % shlex.quote(port))
print("GW_CFG=%s" % shlex.quote(gwcfg))
PY
)"

if [ -z "${PATH_PORT:-}" ]; then
    echo "[route] $CLIENT has no available provisioning path (not found in policy?)"
    echo "route=none"
    exit 0
fi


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


DIGESTS=$(python3 - "$ROOT" "$CLIENT" "$GW_CFG" <<'PY'
import hashlib
import sys

root, client, gwcfg = sys.argv[1], sys.argv[2], sys.argv[3]


def h(p):
    try:
        return hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError:
        return "absent"


print(h(f"{root}/clients/bin/{client}"))
print(h(f"{root}/{gwcfg}") if gwcfg else "none")
PY
)
CDIG=$(printf '%s' "$DIGESTS" | sed -n 1p)
GDIG=$(printf '%s' "$DIGESTS" | sed -n 2p)


CACHED=$(python3 - "$CACHE" "$CLIENT" "$CDIG" "$GDIG" <<'PY'
import json
import sys

path, client, cdig, gdig = sys.argv[1:5]
try:
    obj = json.load(open(path, encoding="utf-8"))
except Exception:
    obj = {}
e = (obj.get("entries") or {}).get(client) or {}
if (e.get("client_digest") == cdig and e.get("gw_config_digest") == gdig
        and e.get("route")):
    print(e["route"])
PY
)
if [ -n "${CACHED:-}" ]; then
    echo "[route] $CLIENT hits cache (mirror and gateway configuration unchanged)"
    echo "route=$CACHED"
    exit 0
fi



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



ROUTE="none"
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
         "client_handshake=$SELF required_group=$REQOK classical_accepted=$CLASSICAL_ACCEPTED"
    if [ "$SELF" = yes ] && [ "$REQOK" = yes ] && [ "$CLASSICAL_ACCEPTED" = no ]; then
        ROUTE="$ENTRANCE"
    fi
elif [ "$TIER" = "low" ]; then
    SELF=no
    client_ok && SELF=yes
    echo "[route] $CLIENT tier=low path=127.0.0.1:$PATH_PORT client_handshake=$SELF"
    if [ "$SELF" = yes ]; then
        ROUTE="$ENTRANCE"
    fi
else
    echo "[route] $CLIENT has no corresponding business in policy"
fi


python3 - "$CACHE" "$CLIENT" "$CDIG" "$GDIG" "$ROUTE" <<'PY'
import json
import sys
import time

path, client, cdig, gdig, route = sys.argv[1:6]
try:
    obj = json.load(open(path, encoding="utf-8"))
except Exception:
    obj = {}
obj.setdefault("version", 1)
obj.setdefault("entries", {})
obj["entries"][client] = {"client_digest": cdig, "gw_config_digest": gdig,
                          "route": route, "probed_at": int(time.time())}
open(path, "w", encoding="utf-8").write(
    json.dumps(obj, ensure_ascii=False, indent=1))
PY

echo "route=$ROUTE"
exit 0

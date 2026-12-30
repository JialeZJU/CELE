#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s1}"
cd "$ROOT" || exit 2
TARGET=2

echo "== 1/5 Shut down existing services (entrypoints modified for new generation must actually restart according to the new generation) =="
sh "$ROOT/server/stop_all.sh" || true

echo "== 2/5 generation: advance two high-sensitivity entries to target generation (declaration) =="
python3 - "$ROOT" "$TARGET" <<'PY'
import json
import sys

root, target = sys.argv[1], int(sys.argv[2])
pol = json.load(open(f"{root}/config/policy.json", encoding="utf-8"))
high = [n for n, e in pol["entrances"].items() if e.get("generation_source")]
p = f"{root}/state/rollout.json"
ro = json.load(open(p, encoding="utf-8"))
for n in high:
    ro.setdefault("entrances", {}).setdefault(n, {})["committed"] = target
ro.setdefault("history", []).append({"action": "commit", "generation": target,
                                     "entrances": high})
json.dump(ro, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(f"rollout.json: {', '.join(high)} -> generation {target}")
PY

echo "== 3/5 ticket ledger: rows below target generation still marked as usable are no longer available =="



python3 - "$ROOT" "$TARGET" <<'PY'
import sqlite3
import sys

root, target = sys.argv[1], int(sys.argv[2])
con = sqlite3.connect(f"{root}/state/tickets.db")
cur = con.execute("UPDATE session_tickets SET status='expired' "
                  "WHERE generation < ? AND status='usable'", (target,))
n = cur.rowcount
con.commit()
left = con.execute("SELECT COUNT(*) FROM session_tickets "
                   "WHERE generation < ? AND status='usable'",
                   (target,)).fetchone()[0]
con.close()
print(f"tickets.db : {n} row old-generation tickets retire as expired (target generation {target})"
      f"Old-generation rows still marked as usable = {left}")
PY

echo "== 4/5 self-launch entry and gateway by current generation =="
sh "$ROOT/server/start_all.sh"

echo "== 5/5 self-check: only recognizes actual negotiated groups and entry’s declared effective generation =="
CA="$ROOT/server/certs/server.crt"
REQ="X25519MLKEM768"

sclient() {   
    H="${2%:*}"
    P="${2##*:}"
    if [ -n "${3:-}" ]; then
        printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
            OPENSSL_CONF="$ROOT/$3" timeout 25 openssl s_client \
                -connect "$H:$P" -tls1_3 -groups "$1" \
                -servername localhost -CAfile "$CA" 2>&1
    else
        printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
            timeout 25 openssl s_client \
                -connect "$H:$P" -tls1_3 -groups "$1" \
                -servername localhost -CAfile "$CA" 2>&1
    fi
}

ok() { printf '%s' "$1" | grep -q 'Cipher is TLS'; }

rc=0
for spec in "vault 9443" "ledger 9444"; do

    set -- $spec
    name="$1"
    gw="$2"
    if ok "$(sclient "$REQ" "127.0.0.1:$gw")"; then
        echo "  ok $name via gateway $gw: group $REQ handshake successful"
    else
        echo "  FAIL $name via gateway $gw: handshake failure in specified group $REQ"
        rc=1
    fi
    if ok "$(sclient "X25519:secp256r1" "127.0.0.1:$gw")"; then
        echo "  FAIL $name via gateway $gw: accepted pure classic client (downgrade path still active)"
        rc=1
    else
        echo "  ok $name via gateway $gw: pure classic client rejected"
    fi

    if grep -q "start entrance=$name .*source=generation:$TARGET" \
            "$ROOT/state/entrance-$name.log"; then
        echo "  ok $name entry process running in generation $TARGET"
    else
        echo "  FAIL $name entry process not running in generation $TARGET (only declaration changed?)"
        rc=1
    fi
done

if ok "$(sclient "X25519" "127.0.0.1:9445")"; then
    echo "  ok compat via gateway 9445: classic client serves normally"
else
    echo "  FAIL compat via gateway 9445: classic client corrupted"
    rc=1
fi
if ok "$(sclient "x25519_frodo640aes" "127.0.0.1:9445" "clients/conf/c-alias.cnf")"; then
    echo "  ok compat via gateway 9445: experimental branch client continues to serve normally"
else
    echo "  FAIL compat via gateway 9445: experimental branch client is damaged"
    rc=1
fi

for p in 8443 8444 8445 9443 9444 9445; do
    if ss -ltn 2>/dev/null | grep -q ":$p\b"; then
        echo "  ok listening to $p"
    else
        echo "  FAIL not listening to $p"
        rc=1
    fi
done

echo "== migrate.sh ended rc= $rc =="
exit $rc

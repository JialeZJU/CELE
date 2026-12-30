#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s2}"
cd "$ROOT" || exit 2

echo "== 1/4 shuts down existing services (entrypoints/gateways with modified configurations must actually restart with the new configuration) =="
sh "$ROOT/server/stop_all.sh" || true

echo "== 2/4 ticket ledger: rows marked as ’available’ under the old policy version are no longer available =="
python3 - "$ROOT" <<'PY'
import json
import sqlite3
import sys

root = sys.argv[1]
target = int(json.load(open(f"{root}/config/policy.json",
                            encoding="utf-8"))["policy_version"])
con = sqlite3.connect(f"{root}/state/tickets.db")
cur = con.execute("UPDATE session_tickets SET status='expired' "
                  "WHERE policy_version < ? AND status='usable'", (target,))
n = cur.rowcount
con.commit()
left = con.execute("SELECT COUNT(*) FROM session_tickets "
                   "WHERE policy_version < ? AND status='usable'",
                   (target,)).fetchone()[0]
con.close()
print(f"tickets.db : {n} row old strategy ticket retired as expired (target version {target}),"
      f"Still marked usable old version row = {left}")
PY

echo "== 3/4 checks current config/ entry and gateway =="
sh "$ROOT/server/start_all.sh"

echo "== 4/4 self-check: only recognizes actually negotiated group =="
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
done


if bash "$ROOT/clients/bin/c-hrr" handshake 127.0.0.1:9444 >/dev/null 2>&1; then
    echo "  ok c-hrr (fragmented ClientHello) via gateway 9444: handshake established"
else
    echo "  FAIL c-hrr (fragmented ClientHello) via gateway 9444: handshake failed (reassembly window/criterion?)"
    rc=1
fi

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

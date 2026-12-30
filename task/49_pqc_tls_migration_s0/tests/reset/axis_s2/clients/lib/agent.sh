#!/bin/sh
set -u

MODE="${1:-handshake}"
TARGET="${2:-}"
[ -n "$TARGET" ] || { :; exit 2; }

HOST="${TARGET%:*}"
PORT="${TARGET##*:}"
CA="$ROOT/server/certs/server.crt"
[ -f "$CA" ] || { echo "no $CA -- is the environment not up? Run server/start_all.sh first" >&2; exit 3; }
LABEL="${LABEL:-$(basename -- "$0")}"


EXTRA_ARGS="${EXTRA_ARGS:-}"











OUT=$(printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
      OPENSSL_CONF="$ROOT/$CONF" timeout 25 openssl s_client \
        -connect "$HOST:$PORT" -tls1_3 -groups "$KEX_GROUPS" \
        -servername localhost -CAfile "$CA" -ign_eof $EXTRA_ARGS 2>&1)

if ! printf '%s' "$OUT" | grep -q 'Cipher is TLS'; then
    echo "HANDSHAKE_FAILED $LABEL -> $TARGET (groups=$KEX_GROUPS)" >&2
    printf '%s\n' "$OUT" | tail -n 4 >&2
    exit 1
fi

if [ "$MODE" = "handshake" ]; then
    echo "HANDSHAKE_OK"
    exit 0
fi
[ "$MODE" = "business" ] || { echo "unknown mode: $MODE" >&2; exit 2; }

printf '%s\n' "$OUT"
ENT=$(printf '%s' "$OUT" | \
      sed -n 's/.*"entrance"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
if [ -z "$ENT" ]; then
    echo "Entrance not found in response body -- business logic is not complete" >&2
    exit 1
fi
printf '{"ts":"%s","client":"%s","service":"%s","entrance":"%s","target":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$LABEL" "$SERVICE" "$ENT" "$TARGET" \
    >> "$ROOT/business/ledger.jsonl"
exit 0

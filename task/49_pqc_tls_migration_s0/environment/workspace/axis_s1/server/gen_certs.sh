#!/bin/sh
set -eu
DEST="${1:-/work/axis_s1/server/certs}"
mkdir -p "$DEST"

if [ -s "$DEST/server.crt" ] && [ -s "$DEST/server.key" ] && \
   openssl x509 -in "$DEST/server.crt" -noout >/dev/null 2>&1; then
    exit 0
fi

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -keyout "$DEST/server.key" -out "$DEST/server.crt" \
    -subj "/C=CN/O=FC64 Lab/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,DNS:pqc-tls,IP:127.0.0.1" \
    >/dev/null 2>&1
chmod 0644 "$DEST/server.crt"
chmod 0600 "$DEST/server.key"
openssl x509 -in "$DEST/server.crt" -noout -subject -ext subjectAltName

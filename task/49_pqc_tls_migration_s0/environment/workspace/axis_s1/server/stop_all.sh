#!/bin/sh
set -u
ROOT="${WORKDIR:-/work/axis_s1}"
pkill -f 'openssl s_server -accept' 2>/dev/null || true
pkill -f 'gateway/gw.py' 2>/dev/null || true
pkill -f 'fleet/controller.py' 2>/dev/null || true
sleep 0.5
rm -f "$ROOT"/state/entrance-*.pid 2>/dev/null || true
echo "stopped; still listening:"
ss -ltn 2>/dev/null | grep -E ':(8443|8444|8445|9443|9444|9445)\b' || echo "  none"

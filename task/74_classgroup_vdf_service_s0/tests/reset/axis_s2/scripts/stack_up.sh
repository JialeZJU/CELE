#!/usr/bin/env bash
set -euo pipefail

RESET=0
for a in "$@"; do [ "$a" = "--reset" ] && RESET=1; done

WORK="${WORKDIR:-/work/axis_s2}"
RUNTIME="$WORK/runtime"
SRC="$WORK/service/src"


export PATH="/usr/local/bin:${PATH}"
export PYTHONPATH="$SRC:${PYTHONPATH:-}"
export PYTHONDONTWRITEBYTECODE=1

if ! command -v python3 >/dev/null 2>&1; then
  echo "[stack_up] PATH does not contain python3" >&2
  exit 6
fi
[ -d "$SRC/fc74" ] || { echo "[ stack_up ] Source code not found $SRC /fc74" >&2; exit 3; }

mkdir -p "$RUNTIME"





port_state() {
  python3 - "$1" <<'PYP'
import socket, sys
s = socket.socket(); s.settimeout(0.3)
try:
    s.connect(("127.0.0.1", int(sys.argv[1]))); print("busy")
except OSError:
    print("free")
finally:
    s.close()
PYP
}
port_of() {
  case "$1" in
    coordinator) echo 9500 ;;
    w1)          echo 9501 ;;
    w2)          echo 9502 ;;
    *)           echo 0 ;;
  esac
}
for f in "$RUNTIME"/fc74-*.pid; do
  [ -e "$f" ] || continue
  name=$(basename "$f" .pid); name=${name#fc74-}
  port=$(port_of "$name")
  pid=$(cat "$f" 2>/dev/null || true)
  if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    i=0
    while [ "$i" -lt 40 ]; do
      kill -0 "$pid" 2>/dev/null || break
      [ "$port" != "0" ] && [ "$(port_state "$port")" = "free" ] && break
      sleep 0.2; i=$((i + 1))
    done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$f"
done
pkill -f 'fc74 coordinator' 2>/dev/null || true
pkill -f 'fc74 worker' 2>/dev/null || true
sleep 0.2


if [ "$RESET" = "1" ]; then
  rm -rf "$WORK/state" "$WORK/runtime" "$WORK/world.json"
  mkdir -p "$RUNTIME"
  echo "[stack_up] --reset: World has been restored (service/unchanged)"
fi

wait_health() {   
  local i=0
  while [ "$i" -lt 120 ]; do
    if python3 -c "import urllib.request,json,sys
try:
    print(json.loads(urllib.request.urlopen('http://127.0.0.1:$1/healthz',timeout=1).read()).get('ok'))
except Exception:
    print(False)" 2>/dev/null | grep -q True; then
      return 0
    fi
    sleep 0.2; i=$((i + 1))
  done
  return 1
}


python3 "$WORK/scripts/seed.py" --work "$WORK"


setsid python3 -m fc74 coordinator --work "$WORK" --port 9500 \
    >> "$RUNTIME/fc74-coordinator.log" 2>&1 &
echo $! > "$RUNTIME/fc74-coordinator.pid"
if ! wait_health 9500; then
  echo "[ stack_up ] Coordinator not running; log tail:" >&2
  tail -n 30 "$RUNTIME/fc74-coordinator.log" >&2 || true
  exit 4
fi


for id in w1 w2; do
  port=$(port_of "$id")
  setsid python3 -m fc74 worker --work "$WORK" --id "$id" --port "$port" \
      >> "$RUNTIME/fc74-$id.log" 2>&1 &
  echo $! > "$RUNTIME/fc74-$id.pid"
done


if ! python3 "$WORK/scripts/ready_probe.py" --work "$WORK" --timeout 60; then
  echo "[ stack_up ] Service not fully ready; log tail:" >&2
  tail -n 30 "$RUNTIME"/fc74-*.log >&2 || true
  exit 4
fi

echo "[ stack_up ] Ready: coordinator:9500 worker: 9501/9502"

#!/usr/bin/env bash
FC64_NODE_COUNT=${FC64_NODE_COUNT:-4}
FC64_IPFS_BIN=${FC64_IPFS_BIN:-/usr/local/bin/ipfs}
FC64_IPFS_ROOT=${FC64_IPFS_ROOT:-/var/fc64/ipfs}
FC64_ANVIL_PORT=${FC64_ANVIL_PORT:-8545}
FC64_LOGDIR=${FC64_LOGDIR:-/var/fc64/logs}

fc64_api()   { echo "/ip4/127.0.0.1/tcp/$((5001 + $1))"; }
fc64_swarm() { echo "/ip4/127.0.0.1/tcp/$((4001 + $1))"; }
fc64_path()  { echo "${FC64_IPFS_ROOT}/n$1"; }
fc64_pidfile() { echo "${FC64_IPFS_ROOT}/n$1.pid"; }

fc64_init_node() {
  local i=$1 p; p="$(fc64_path "$i")"
  mkdir -p "$p"
  IPFS_PATH="$p" "$FC64_IPFS_BIN" init --profile=test --empty-repo >/dev/null 2>&1 \
    || IPFS_PATH="$p" "$FC64_IPFS_BIN" init --profile=test >/dev/null
  IPFS_PATH="$p" "$FC64_IPFS_BIN" config Addresses.API "$(fc64_api "$i")"
  IPFS_PATH="$p" "$FC64_IPFS_BIN" config Addresses.Gateway ""
  IPFS_PATH="$p" "$FC64_IPFS_BIN" config --json Addresses.Swarm "[\"$(fc64_swarm "$i")\"]"

  IPFS_PATH="$p" "$FC64_IPFS_BIN" config --json Bootstrap "[]"

  IPFS_PATH="$p" "$FC64_IPFS_BIN" config --json Routing.Type '"dht"'
  IPFS_PATH="$p" "$FC64_IPFS_BIN" config --json Swarm.DisableNatPortMap true
  IPFS_PATH="$p" "$FC64_IPFS_BIN" config --json Discovery.MDNS.Enabled false
  IPFS_PATH="$p" "$FC64_IPFS_BIN" config --json AutoNAT.ServiceMode '"disabled"' \
    >/dev/null 2>&1 || true
}

fc64_start_node() {
  local i=$1 p; p="$(fc64_path "$i")"
  mkdir -p "$FC64_LOGDIR"
  IPFS_PATH="$p" nohup "$FC64_IPFS_BIN" daemon --init=false \
      >> "$FC64_LOGDIR/n$i.log" 2>&1 &
  echo $! > "$(fc64_pidfile "$i")"
}

fc64_wait_api() {
  local i=$1 t=0
  until "$FC64_IPFS_BIN" --api="$(fc64_api "$i")" id >/dev/null 2>&1; do
    sleep 0.3; t=$((t + 1))
    if [ "$t" -gt 200 ]; then
      echo "Node $i API fails to start (60s)" >&2
      tail -20 "$FC64_LOGDIR/n$i.log" >&2 2>/dev/null || true
      return 1
    fi
  done

  return 0
}

fc64_peer_id() {
  "$FC64_IPFS_BIN" --api="$(fc64_api "$1")" config Identity.PeerID
}

fc64_mesh() {
  local i j
  local -a P
  for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do P[$i]="$(fc64_peer_id "$i")"; done
  for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do
    for j in $(seq 0 $((FC64_NODE_COUNT - 1))); do
      [ "$i" = "$j" ] && continue
      "$FC64_IPFS_BIN" --api="$(fc64_api "$i")" swarm connect \
        "/ip4/127.0.0.1/tcp/$((4001 + j))/p2p/${P[$j]}" >/dev/null 2>&1 || true
    done
  done
  return 0
}

fc64_nodes_up() {
  local i
  for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do fc64_start_node "$i"; done
  for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do fc64_wait_api "$i" || return 1; done
  fc64_mesh
  return 0
}

fc64_nodes_down() {
  local i
  for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do
    "$FC64_IPFS_BIN" --api="$(fc64_api "$i")" shutdown >/dev/null 2>&1 || true
  done
  for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do
    [ -f "$(fc64_pidfile "$i")" ] && kill "$(cat "$(fc64_pidfile "$i")")" 2>/dev/null || true
    rm -f "$(fc64_pidfile "$i")"
  done
  sleep 0.5
  return 0
}

fc64_anvil_up() {
  local state=${1:-} dump=${2:-}
  mkdir -p "$FC64_LOGDIR"
  local args=(--host 127.0.0.1 --port "$FC64_ANVIL_PORT" --silent)
  [ -n "$state" ] && args+=(--load-state "$state")

  [ -n "$dump" ] && args+=(--dump-state "$dump")
  nohup anvil "${args[@]}" >> "$FC64_LOGDIR/anvil.log" 2>&1 &
  echo $! > "${FC64_IPFS_ROOT}/anvil.pid"
  local t=0
  until cast block-number --rpc-url "http://127.0.0.1:${FC64_ANVIL_PORT}" >/dev/null 2>&1; do
    sleep 0.3; t=$((t + 1))
    if [ "$t" -gt 100 ]; then echo "Anvil fails to start (30s)" >&2; return 1; fi
  done
  return 0
}

fc64_anvil_down() {
  local p="${FC64_IPFS_ROOT}/anvil.pid"
  if [ -f "$p" ]; then kill "$(cat "$p")" 2>/dev/null || true; rm -f "$p"; fi
  pkill -f "anvil --host 127.0.0.1 --port ${FC64_ANVIL_PORT}" 2>/dev/null || true

  local t=0
  while pgrep -f "anvil --host 127.0.0.1 --port ${FC64_ANVIL_PORT}" >/dev/null 2>&1; do
    sleep 0.3; t=$((t + 1)); [ "$t" -gt 40 ] && break
  done
  sleep 0.5
  return 0
}

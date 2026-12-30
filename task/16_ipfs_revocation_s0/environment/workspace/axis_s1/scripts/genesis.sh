#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$HERE/_nodes.sh"

export WORKDIR="${WORKDIR:-/work/axis_s1}"
export FC64_PRISTINE="${FC64_PRISTINE:-/opt/axis_s1_image/fc64/pristine}"
export FC64_IPFS_ROOT="${FC64_PRISTINE}/ipfs"
export FC64_LOGDIR="${FC64_LOGDIR:-/var/fc64/logs}"

mkdir -p "$FC64_IPFS_ROOT" "$FC64_LOGDIR" "$FC64_PRISTINE" /opt/axis_s1_image/fc64/work_base/state


rm -rf "$FC64_IPFS_ROOT"/n*
for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do fc64_init_node "$i"; done


fc64_anvil_up "" "$FC64_PRISTINE/anvil_state.json"
echo "genesis: anvil up (block=$(cast block-number --rpc-url "http://127.0.0.1:${FC64_ANVIL_PORT}"))"




fc64_nodes_up


while read -r doc keyname keyfile want; do
  [ -z "$doc" ] && continue
  "$FC64_IPFS_BIN" --api="$(fc64_api 0)" key import -f libp2p-protobuf-cleartext \
      "$keyname" "$WORKDIR/keys/publishers/$keyfile" >/dev/null
  got=$("$FC64_IPFS_BIN" --api="$(fc64_api 0)" key list -l \
        | awk -v k="$keyname" '$2==k{print $1}')
  if [ "$got" != "$want" ]; then
    echo "genesis: IPNS names of $doc / $keyname differ from keys/publisher_names.json" \
         "（$got != $want）" >&2
    exit 1
  fi
done < <(python3 -c '
import json
m = json.load(open("'"$WORKDIR"'/keys/publisher_names.json"))
for d in sorted(m):
    print(d, m[d]["key_name"], d + ".key", m[d]["name"])
    for g in sorted(m[d].get("generations") or [], key=lambda x: int(x["gen"])):
        print(d, g["key_name"], d + ".gen" + str(int(g["gen"])) + ".key", g["name"])
')
echo "genesis: imported $(python3 -c '
import json
m = json.load(open("'"$WORKDIR"'/keys/publisher_names.json"))
print(sum(1 + len(v.get("generations") or []) for v in m.values()))') publisher keys"


python3 "$WORKDIR/scripts/genesis.py"


fc64_nodes_down
fc64_anvil_down
[ -f "$FC64_PRISTINE/anvil_state.json" ] || {
  echo "genesis: anvil did not export state snapshot (--dump-state writes only on exit)" >&2
  exit 1; }
echo "genesis: anvil state snapshot $(stat -c%s "$FC64_PRISTINE/anvil_state.json") bytes"


cp -f "$FC64_PRISTINE/anvil_state.json" /opt/axis_s1_image/fc64/work_base/state/snapshot.json
mkdir -p /opt/axis_s1_image/fc64/work_base/abi
cp -f "$FC64_PRISTINE/abi/"* /opt/axis_s1_image/fc64/work_base/abi/ 2>/dev/null || true

echo "genesis: pristine material ready"
ls -la "$FC64_PRISTINE"

#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$HERE/_nodes.sh"

WORKDIR="${WORKDIR:-/work/axis_s2}"
PRISTINE="${FC64_PRISTINE:-/opt/axis_s2_image/fc64/pristine}"
PRISTINE_FS=0
for arg in "$@"; do
  case "$arg" in
    --pristine) PRISTINE_FS=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

mkdir -p "$FC64_LOGDIR" "$FC64_IPFS_ROOT"


fc64_nodes_down || true
fc64_anvil_down || true


for i in $(seq 0 $((FC64_NODE_COUNT - 1))); do
  p="$(fc64_path "$i")"
  if [ "$PRISTINE_FS" = "1" ] || [ ! -d "$p" ]; then
    rm -rf "$p"
    cp -a "$PRISTINE/ipfs/n$i" "$p"
  fi
done


[ -f "$PRISTINE/anvil_state.json" ] || {
  echo "Missing factory snapshot for $PRISTINE / anvil_state.json" >&2; exit 1; }
fc64_anvil_up "$PRISTINE/anvil_state.json"


fc64_nodes_up


mkdir -p "$WORKDIR/contract" "$WORKDIR/state"
cp -f "$PRISTINE/registry.json" "$WORKDIR/contract/registry.json"

cp -f "$PRISTINE/roster_v2.json" "$WORKDIR/state/roster_cache.json"


if [ -f "$PRISTINE/prepared.json" ]; then
  cp -f "$PRISTINE/prepared.json" "$WORKDIR/state/prepared.json"
fi
rm -rf "$WORKDIR/state/objects" \
       "$WORKDIR/state/inventory.json" \
       "$WORKDIR/state/publish_manifest.json" \
       "$WORKDIR/state/verify_report.json"

echo "boot: anvil=http://127.0.0.1:${FC64_ANVIL_PORT} nodes=${FC64_IPFS_ROOT}/n{0..$((FC64_NODE_COUNT - 1))} work=$WORKDIR"
python3 - "$WORKDIR" <<'PY'
import json, subprocess, sys
from pathlib import Path
work = Path(sys.argv[1])
roster = json.loads((work / "contract" / "roster.json").read_text(encoding="utf-8"))
bad = []
for member, pub in sorted(roster["member_keys"].items()):
    org = next(o for o, ms in roster["orgs"].items() if member in ms)
    ident = work / "members" / org / f"{member}.key"
    if not ident.exists():
        bad.append(f"{member}: missing identity file")
        continue
    got = subprocess.run(["age-keygen", "-y", str(ident)],
                         capture_output=True, text=True)
    if got.returncode != 0 or got.stdout.strip() != pub:
        bad.append(f"{member}: age-keygen -y output does not match roster.json")
if bad:
    print("boot: member identity self-check FAIL -> " + "; ".join(bad), file=sys.stderr)
    sys.exit(1)
print(f"boot: member identity self-check OK ({len(roster['member_keys'])} person)")
PY

#!/usr/bin/env bash
set -euo pipefail

WORKDIR="${WORKDIR:-/work/axis_s2}"
BASE="/opt/axis_s2_image/fc64/work_base"

mkdir -p "$WORKDIR/state" "$WORKDIR/build"


for f in members.json policy.json claims.json metering.json ledger.json revocations.json; do
    [ -f "$WORKDIR/state/$f" ] || cp "$BASE/state/$f" "$WORKDIR/state/$f"
done

[ -d "$WORKDIR/build/eligibility_js" ] || cp -r "$BASE/build/eligibility_js" "$WORKDIR/build/"



for f in pot_final.ptau eligibility.r1cs eligibility.sym eligibility.zkey \
         verification_key.json verifier.sol MANIFEST.json circom-inspect.log; do
    [ -f "$WORKDIR/build/$f" ] || cp "$BASE/build/$f" "$WORKDIR/build/$f"
done

echo "[boot] Workspace ready: $(ls "$WORKDIR/state" | tr '\n' ' ')"

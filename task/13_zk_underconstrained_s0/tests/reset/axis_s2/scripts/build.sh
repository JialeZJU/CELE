#!/usr/bin/env bash
set -euo pipefail

WORKDIR="${WORKDIR:-/work/axis_s2}"
cd "$WORKDIR"

make all
echo "[build] Output:"
ls -l build/eligibility.r1cs build/eligibility.zkey build/verification_key.json \
      build/verifier.sol build/eligibility_js/eligibility.wasm 2>/dev/null || true

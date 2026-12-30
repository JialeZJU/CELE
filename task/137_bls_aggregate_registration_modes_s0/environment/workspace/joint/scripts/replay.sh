#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH=/work/joint/service/src
rm -rf /work/joint/state
mkdir -p /work/joint/state
python3 -m rollout --work /work/joint apply --txid rollout-a --plan /work/joint/factory/plan_a.json
python3 -m rollout --work /work/joint apply --txid rollout-b --plan /work/joint/factory/plan_b.json
python3 -m rollout --work /work/joint status

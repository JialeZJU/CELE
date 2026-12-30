#!/usr/bin/env bash
set -euo pipefail

WORKDIR="${WORKDIR:-/work/axis_s1}"
BASE="/opt/axis_s1_image/fc64/work_base"
cd "$WORKDIR"

bash scripts/boot.sh
bash scripts/build.sh



python3 - <<'PY'
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from registry import state

state.save_ledger({"period": state.load_policy()["period"],
                   "accepted": [], "rejected": []})
print("[replay] ledger cleared as of this period")
PY

python3 claim/claim.py --all

echo "[replay] current ledger:"
python3 registry/accept.py --status

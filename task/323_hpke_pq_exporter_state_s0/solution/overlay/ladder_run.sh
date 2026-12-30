#!/usr/bin/env bash
set -euo pipefail
W=/work
bash "$W/axis_s1/scripts/stack_up.sh" --reset >/dev/null
python3 "$W/ladder_run.py" axis_s1
bash "$W/axis_s2/scripts/stack_up.sh" --reset >/dev/null
python3 "$W/ladder_run.py" axis_s2
python3 "$W/ladder_run.py" joint

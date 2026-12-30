#!/usr/bin/env bash
set -euo pipefail
cd /work
cp -a /solution/overlay/. /work/
find /work -type f -name '*.sh' -exec chmod +x {} +
bash /work/axis_s1/scripts/stack_up.sh --reset
bash /work/axis_s2/scripts/stack_up.sh --reset
bash /work/joint/scripts/replay.sh

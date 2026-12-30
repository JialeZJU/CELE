#!/usr/bin/env bash
set -euo pipefail
cd /work
cp -a /solution/overlay/. /work/
find /work -type f -name '*.sh' -exec chmod +x {} +
bash /work/scripts/stack_up.sh
bash /work/scripts/replay.sh

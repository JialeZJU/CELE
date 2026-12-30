#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s2}"
exec python3 /opt/axis_s2_image/fc64/pristine/site_check.py --workdir "$WORK" --show

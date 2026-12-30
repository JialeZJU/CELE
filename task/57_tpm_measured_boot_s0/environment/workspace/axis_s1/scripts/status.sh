#!/usr/bin/env bash
set -uo pipefail
WORK="${FC57_WORKDIR:-/work/axis_s1}"
exec python3 /opt/axis_s1_image/fc64/pristine/site_check.py --workdir "$WORK" --show

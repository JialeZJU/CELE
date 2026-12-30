#!/usr/bin/env bash
set -euo pipefail
export WORKDIR="${WORKDIR:-/work/axis_s2}"
cd "$WORKDIR"


python3 -m platform.cli inventory

python3 -m platform.cli publish

python3 -m platform.cli verify

python3 -m platform.cli report

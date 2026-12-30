#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
python3 scripts/seed.py --work "$root" --reset
python3 scripts/ready_probe.py
echo "ready: $root"

#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
"${PYTHON:-python3}" scripts/seed.py --work "$root" --reset >/dev/null
"${PYTHON:-python3}" scripts/fcctl.py run goal --work "$root" >/dev/null
"${PYTHON:-python3}" scripts/fcctl.py run migrate --work "$root" >/dev/null
echo "replayed: $root"

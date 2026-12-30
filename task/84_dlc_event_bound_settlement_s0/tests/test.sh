#!/usr/bin/env bash
set -euo pipefail
cd /work
mkdir -p /logs/verifier
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 python3 -I -B /tests/verify.py

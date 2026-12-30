#!/usr/bin/env bash
set -euo pipefail
selector="${1:-}"
shift || true
if [[ "$selector" == "s1" ]]; then
  export WORKDIR=/work/axis_s1
  export HOME=/tmp/fc64-runtime/axis_s1/home
  export XDG_CACHE_HOME=/tmp/fc64-runtime/axis_s1/xdg-cache
  export TMPDIR=/tmp/fc64-runtime/axis_s1/tmp
  export PATH=/opt/axis_s1_image/fc64/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  export LANG=C.UTF-8
  export LC_ALL=C.UTF-8
  export PYTHONNOUSERSITE=1
  export PYTHONDONTWRITEBYTECODE=1
  export PYTHONUNBUFFERED=1
  export PYTHONPATH=/opt/axis_s1_image/fc64
  export NODE_PATH=/opt/zk/node_modules
  export npm_config_cache=/tmp/fc64-runtime/axis_s1/npm-cache
elif [[ "$selector" == "s2" ]]; then
  export WORKDIR=/work/axis_s2
  export HOME=/tmp/fc64-runtime/axis_s2/home
  export XDG_CACHE_HOME=/tmp/fc64-runtime/axis_s2/xdg-cache
  export TMPDIR=/tmp/fc64-runtime/axis_s2/tmp
  export PATH=/opt/axis_s2_image/fc64/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  export LANG=C.UTF-8
  export LC_ALL=C.UTF-8
  export PYTHONNOUSERSITE=1
  export PYTHONDONTWRITEBYTECODE=1
  export PYTHONUNBUFFERED=1
  export PYTHONPATH=/opt/axis_s2_image/fc64
  export NODE_PATH=/opt/zk/node_modules
  export npm_config_cache=/tmp/fc64-runtime/axis_s2/npm-cache
else
  :
  exit 64
fi
install -d -m 700 "$HOME" "$XDG_CACHE_HOME" "$TMPDIR" "${HOME}/go" "${GOCACHE:-$XDG_CACHE_HOME/go-build}"
exec "$@"

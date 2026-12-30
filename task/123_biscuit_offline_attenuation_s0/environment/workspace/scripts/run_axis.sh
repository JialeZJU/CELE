#!/usr/bin/env bash
set -euo pipefail
selector="${1:-}"
shift || true
if [[ "$selector" == "s1" ]]; then
  export WORKDIR=/work/axis_s1
  export HOME=/tmp/fc64-runtime/axis_s1/home
  export XDG_CACHE_HOME=/tmp/fc64-runtime/axis_s1/xdg-cache
  export TMPDIR=/tmp/fc64-runtime/axis_s1/tmp
  export PATH=/usr/local/cargo/bin:/opt/axis_s1_image/fc123/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  export LANG=C.UTF-8
  export LC_ALL=C.UTF-8
  export PYTHONNOUSERSITE=1
  export PYTHONDONTWRITEBYTECODE=1
  export PYTHONUNBUFFERED=1
  export PYTHONPATH=
  export RUSTUP_HOME=/usr/local/rustup
  export CARGO_HOME=/tmp/fc64-runtime/axis_s1/cargo-home
  export CARGO_TARGET_DIR=/work/axis_s1/service/target
  export CARGO_NET_OFFLINE=true
  export FC64_CARGO_VENDOR=/opt/axis_s1_image/fc123/vendor
elif [[ "$selector" == "s2" ]]; then
  export WORKDIR=/work/axis_s2
  export HOME=/tmp/fc64-runtime/axis_s2/home
  export XDG_CACHE_HOME=/tmp/fc64-runtime/axis_s2/xdg-cache
  export TMPDIR=/tmp/fc64-runtime/axis_s2/tmp
  export PATH=/usr/local/cargo/bin:/opt/axis_s2_image/fc123/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  export LANG=C.UTF-8
  export LC_ALL=C.UTF-8
  export PYTHONNOUSERSITE=1
  export PYTHONDONTWRITEBYTECODE=1
  export PYTHONUNBUFFERED=1
  export PYTHONPATH=
  export RUSTUP_HOME=/usr/local/rustup
  export CARGO_HOME=/tmp/fc64-runtime/axis_s2/cargo-home
  export CARGO_TARGET_DIR=/work/axis_s2/service/target
  export CARGO_NET_OFFLINE=true
  export FC64_CARGO_VENDOR=/opt/axis_s2_image/fc123/vendor
else
  :
  exit 64
fi
install -d -m 700 "$HOME" "$XDG_CACHE_HOME" "$TMPDIR" "${HOME}/go" "${GOCACHE:-$XDG_CACHE_HOME/go-build}"
install -d -m 700 "$CARGO_HOME"
exec "$@"

#!/usr/bin/env bash
set -euo pipefail

WORK="${WORKDIR:-/work/axis_s2}"
: "${WORK:=/work/axis_s2}"


export PATH="/usr/local/bin:/usr/bin:/bin:${PATH}"

UP="${FC137_UPSTREAM:-/opt/axis_s2_image/fc137/upstream}"
[ -d "$UP/blst" ] || UP="$WORK/upstream"
[ -d "$UP/blst" ] || { echo "build.sh: upstream/blst not found" >&2; exit 127; }

OUT="${FC137_LIBDIR:-/opt/axis_s2_image/fc137}"
mkdir -p "$OUT" "$WORK/service/build"

CC="${CC:-cc}"
command -v "$CC" >/dev/null 2>&1 || { echo "build.sh: C compiler not found $CC" >&2; exit 127; }



if [ ! -s "$UP/blst/libblst.a" ] || [ "$(stat -c %s "$UP/blst/libblst.a" 2>/dev/null || echo 0)" -lt 100000 ]; then
  ( cd "$UP/blst" && rm -f libblst.a *.o && sh build.sh )
fi


"$CC" -O2 -fPIC -shared -Wall -Wextra \
      -I"$UP/blst/bindings" \
      -o "$OUT/libfc137.so" \
      "$WORK/service/csrc/blst_adapter.c" \
      "$UP/blst/libblst.a" -Wl,-Bsymbolic
cp -f "$OUT/libfc137.so" "$WORK/service/build/libfc137.so" 2>/dev/null || true
echo "build.sh: built $OUT/libfc137.so"

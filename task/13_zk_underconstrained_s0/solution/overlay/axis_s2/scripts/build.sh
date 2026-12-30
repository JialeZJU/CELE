#!/usr/bin/env bash
set -euo pipefail

WORKDIR="${WORKDIR:-/work/axis_s2}"
LIB="/opt/axis_s2_image/zk/node_modules"
cd "$WORKDIR"
mkdir -p build

POT="build/pot_final.ptau"
STAMP="build/.build_stamp"
ARTIFACTS="build/eligibility.r1cs build/eligibility.sym build/eligibility_js/eligibility.wasm build/eligibility.zkey build/verification_key.json build/verifier.sol"

src_hash="$(cat circuits/*.circom | sha256sum | cut -d' ' -f1)"


art_hash() {
    for a in $ARTIFACTS; do
        if [ -e "$a" ]; then sha256sum "$a"; else echo "MISSING $a"; fi
    done | sha256sum | cut -d' ' -f1
}

if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$src_hash $(art_hash)" ]; then
    echo "[build] Source code (${src_hash:0:12}) and artifacts match the previous build — skip recompilation"
    exit 0
fi

if [ ! -f "$POT" ]; then

    cp -f /opt/axis_s2_image/zk/pot/pot_final.ptau "$POT"
fi

echo "[build] Source code and artifacts are inconsistent (or artifacts are incomplete) — full rebuild from circuits/"
echo "[build] Compile circuits/eligibility.circom (including --inspect static checks)"

circom circuits/eligibility.circom --r1cs --wasm --sym --inspect \
    -o build -l "$LIB" 2>&1 | tee build/circom-inspect.log

echo "[build] groth16 setup (local composition parameters)"
snarkjs groth16 setup build/eligibility.r1cs "$POT" build/eligibility_0000.zkey
snarkjs zkey contribute build/eligibility_0000.zkey build/eligibility.zkey \
    --name="fc64 local synthetic experiment (not a ceremony)" \
    -e="fc64-13-local-synthetic-zkey"
rm -f build/eligibility_0000.zkey
snarkjs zkey export verificationkey build/eligibility.zkey build/verification_key.json
snarkjs zkey export solidityverifier build/eligibility.zkey build/verifier.sol

snarkjs r1cs info build/eligibility.r1cs | tee build/r1cs-info.txt
echo "$src_hash $(art_hash)" > "$STAMP"
echo "[build] output: $(ls build | tr '\n' ' ')"

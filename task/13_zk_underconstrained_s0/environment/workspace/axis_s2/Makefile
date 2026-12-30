
CIRCOM_LIB := /opt/axis_s2_image/zk/node_modules
CIRCUIT    := circuits/eligibility.circom
SOURCES    := $(wildcard circuits/*.circom)
BUILD      := build

R1CS := $(BUILD)/eligibility.r1cs
SYM  := $(BUILD)/eligibility.sym
WASM := $(BUILD)/eligibility_js/eligibility.wasm
ZKEY := $(BUILD)/eligibility.zkey
VK   := $(BUILD)/verification_key.json
VER  := $(BUILD)/verifier.sol
POT  := $(BUILD)/pot_final.ptau

.PHONY: all info clean

all: $(WASM) $(ZKEY) $(VK) $(VER)

$(R1CS) $(SYM) $(WASM): $(SOURCES)
	circom $(CIRCUIT) --r1cs --wasm --sym --inspect -o $(BUILD) -l $(CIRCOM_LIB)

$(ZKEY): $(POT)
	snarkjs groth16 setup $(R1CS) $(POT) $(BUILD)/eligibility_0000.zkey
	snarkjs zkey contribute $(BUILD)/eligibility_0000.zkey $(ZKEY) \
	    --name="fc64 local synthetic experiment (not a ceremony)" \
	    -e="fc64-13-local-synthetic-zkey"
	rm -f $(BUILD)/eligibility_0000.zkey

$(VK) $(VER): $(ZKEY)
	snarkjs zkey export verificationkey $(ZKEY) $(VK)
	snarkjs zkey export solidityverifier $(ZKEY) $(VER)

info:
	circom --version
	snarkjs r1cs info $(R1CS)

clean:
	rm -f $(R1CS) $(SYM) $(VK) $(VER)
	rm -rf $(BUILD)/eligibility_js

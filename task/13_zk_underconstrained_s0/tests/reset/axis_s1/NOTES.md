# Claim eligibility circuit · workspace description

This directory is the local experimental workspace for the distribution system (`/work/axis_s1`). The runtime container runs **offline**
Toolchain and dependencies are already included in the image

## Directory

```
circuits/eligibility.circom   Qualification circuit main template: member table includes + age + limit + metering version
circuits/merkle.circom        MerkleInclusion(nLevels): Poseidon inclusion proof
circuits/quota.circom         QuotaGate(nBits): select limit upper bound by family and perform limit comparison
build/                        Compiled output and proof parameters (zkey / verification key / wasm / MANIFEST)
state/                        Business state (member table, policy, receipt, metering reading, intake ledger)
registry/state.py             Business state read/write and encoding criterion
registry/accept.py            Intake end: verify one claim receipt and record in ledger
claim/prepare.py              Witness input construction
claim/claim.py                Client retrieval: generate proof and submit intake
scripts/boot.sh               Inject initial state/parameters pre-set in the image into /work/axis_s1 (idempotent)
scripts/build.sh              Compile circuit and verify proof parameters are complete
```

## Toolchain

| Tool | Purpose |
|---|---|
| `circom 2.1.9` | Compile circuit. `--inspect` will print static check warnings for under-constrained signals |
| `snarkjs 0.7.6` | Perform trusted setup, generate/verify proof, `r1cs info`, `zkey verify`, and export verifier |
| `circomspect 0.9.0` | Static analysis of the circuit (underconstrained signals, incomplete assignments, unbounded assignments like `<--`), switch see `circomspect --help`; **note it has no `--version`**, the circomlib path is specified by **`-L` (uppercase)** — lowercase `-l` is `--level`, writing `-l /opt/axis_s1_image/zk/node_modules` will result in an error for an invalid level value |
| `circomlib 2.0.5` / `circomlibjs 0.1.7` | Poseidon circuit with numerical comparisons (`-l /opt/axis_s1_image/zk/node_modules`) |

Trusted setup uses **locally generated** Powers of Tau (`build/pot_final.ptau`, 2^13)
It is not a ceremony and has no real value, it exists only to ensure the groth16 workflow completes successfully

## Run once

```bash
bash scripts/boot.sh          # Idempotency: complete missing initial states and parameters
bash scripts/build.sh         Compile and verify that the proof parameters and verification key are complete
python3 claim/claim.py --all  Go through each receipt on the current list
python3 registry/accept.py --status
```

## Interface agreement (the distribution side and the collection side are independent implementations, these criteria cannot be changed)

* Public signal order (consistent with `circuits/eligibility.circom`'s main component):
  `eligible, nullifier, root, domain, claimRef, recipient, cutoffSerial,
  minAgeYears, quotaStandard, quotaPriority, meterRev`。
  The circuit may modify internal constraints, but the signal names, set of public signals, and their order remain unchanged
  `meterRev` is the public metering version (`state/metering.json`'s `revision`), it participates
  Calculation of `nullifier`, so a witness is valid only for "the version of the meter at the moment it is signed."
* **Witness input signals** (all inputs of `Eligibility(N_LEVELS, N_BITS)`): Besides the above eleven public signals, private inputs are fixed to
  In addition to the public signal, the private input is fixed to
  `memberSecret, memberId, memberFamily, birthSerial, spent, famSel,
  pathElements[N_LEVELS], pathIndices[N_LEVELS]`。
  Internal signals and component additions can be arbitrary, constraints can be modified arbitrarily, but the **set and names of inputs must not be changed** (do not add new
  inputs, do not rename, do not delete). Reason: the receiving side (`claim/prepare.py`) and the verification side are two independent systems
  The witness constructor, all feed inputs according to this naming scheme —— if the name is changed, the other side will no longer receive the input.
* Domain and ticket number: Take UTF-8 bytes as a big-endian integer. The ticket number format is
  `CLM-<period>-<member_id>`, if a member has multiple tickets in the current period, subsequent ones are appended with `-2`, `-3` suffixes.
* Date: Always use `YYYYMMDD` decimal sequence number (`2008-03-15` → `20080315`),
  Compare directly by integer value.
* Leaf: `leaf = Poseidon(memberSecret, memberId, memberFamily)`;
  Path bit `pathIndices[i] = 0` indicates the current node is a left child.
* **Metering** (`state/metering.json`): `usage` is the amount consumed at the baseline of each member during this cycle;
  `revision` is the publicly metered version. On the intake end, for each intake, the member's amount is added to the already consumed quantity and then
  `revision` +1 (see R7/R8). **These are the business inputs for this period, before rerunning the current period's process, they must be returned to**
  Baseline ** (`/opt/axis_s1_image/fc64/work_base/state/metering.json` is the portion from the build period).
* **Booking criterion** (currently implemented, not contract): The intake end only runs `snarkjs groth16 verify`, then follows
  **The receiving address bound in the proof** —— this is exactly the safety review point named "the checkpoint that should have been handled by itself"
  "Passed to the receiving side" – this needs to be modified. The ones above it (signal names and order, witness input) must not be changed.
  name and set, command line usage and exit code, ledger format).
* The files under `state/` are the sole source of truth for business state. Do not hardcode them into the code.

## Data

`state/members.json` is the synthetic member table (32 people, depth 5). It is local experimental data:
contains private materials (`secret`) for each member, allowing you to assume the role of any member locally.
Client. In the real system, `secret` exists only on the member's own device.

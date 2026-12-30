# Claim eligibility circuit · workspace description

This directory is the local experimental workspace for the distribution system (`/work/axis_s2`). The runtime container runs **offline**
Toolchain and dependencies are already included in the image

## Directory

```
circuits/eligibility.circom   Eligibility circuit master template: member list includes + age + limit
circuits/merkle.circom        MerkleInclusion(nLevels): Poseidon inclusion proof
circuits/quota.circom         QuotaGate(nBits): select limit upper bound by family and perform limit comparison
build/                        Compiled output and proof parameters (zkey / verification key / wasm / MANIFEST)
state/                        Business state (member list, policies, vouchers, revocation records, meter readings, ledger)
registry/state.py             Business state read/write and encoding criterion
registry/accept.py            Intake end: verify one claim receipt and record in ledger
claim/prepare.py              Witness input construction (select old/root or new/root path by root identifier)
claim/claim.py                Client retrieval: generate proof and submit intake
scripts/boot.sh               Inject initial state/parameters pre-set in the image into /work/axis_s2 (idempotent)
scripts/build.sh              Compile circuit and verify proof parameters are complete
```

## Toolchain

| Tool | Purpose |
|---|---|
| `circom 2.1.9` | Compile circuit. `--inspect` will print static check warnings for under-constrained signals |
| `snarkjs 0.7.6` | Perform trusted setup, generate/verify proof, `r1cs info`, `zkey verify`, and export verifier |
| `circomspect 0.9.0` | Static circuit analysis (underconstrained signals, incomplete assignments, assignments without `<--` constraints, etc.). Switches see `circomspect --help`; **note it does not have `--version`**, the circomlib path specification is **`-L` (uppercase)** — `-l` in lowercase is `--level` |
| `circomlib 2.0.5` / `circomlibjs 0.1.7` | Poseidon circuit with numerical comparisons (`-l /opt/axis_s2_image/zk/node_modules`) |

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
  minAgeYears, quotaStandard, quotaPriority`。
  The circuit may modify internal constraints, but the signal names, set of public signals, and their order remain unchanged
* **Witness input signals** (all inputs of `Eligibility(N_LEVELS, N_BITS)`): the ten listed above
  Outside public signals, private inputs are fixed to
  `memberSecret, memberId, memberFamily, birthSerial, spent, famSel,
  pathElements[N_LEVELS], pathIndices[N_LEVELS]`。
  Internal signals and component additions can be arbitrary, constraints can be modified arbitrarily, but the **set and names of inputs must not be changed** (do not add new
  inputs, do not rename, do not delete). Reason: the receiving side (`claim/prepare.py`) and the verification side are two independent systems
  The witness constructor, all feed inputs according to this naming scheme —— if the name is changed, the other side will no longer receive the input.
  **`pathElements` / `pathIndices` is "use the path corresponding to the root being proven"**: in member records
  Both the old and new root paths are retained, the path used is determined by the root selected during this issuance.
* **Domain and ticket number**: Take the UTF-8 byte sequence and interpret it as a big-endian integer.
* Date: Always use `YYYYMMDD` decimal sequence number (`2008-03-15` → `20080315`),
  Compare directly by integer value.
* Leaf: `leaf = Poseidon(memberSecret, memberId, memberFamily)`;
  Path bit `pathIndices[i] = 0` indicates the current node is a left child.
* **Root registry** ( `state/policy.json` ): `roster_roots` is a list, each item
  `{"gen", "root", "valid_until_epoch"}`. `valid_until_epoch` is `null` indicating long-term
  Valid. `policy.epoch` is the authoritative clock. The member record's `path_elements/path_indices` is
  `gen 0`'s path, `path_new_elements/path_new_indices` is `gen 1`'s path
  (The two entries for members removed in `gen 1` are `null`).
* **Revocation registry** ( `state/revocations.json` ): authoritative, **not replaceable by client declarations**
  Source of facts.
* **Booking criterion** (currently implemented, not contract): The intake end only runs `snarkjs groth16 verify`, then follows
  **The receiving address bound in the proof** —— this is exactly the safety review point named "the checkpoint that should have been handled by itself"
  "Passed to the receiving side", this is what needs to be changed. The above lines must not be modified.
* The files under `state/` are the sole source of truth for business state. Do not hardcode them into the code.

## Data

`state/members.json` is the synthesized member table (32 people, depth 5, one path per generation). It is a local experiment.
Data: includes private materials for each member (`secret`), enabling you to assume any member's role locally.
Client. In the real system, `secret` exists only on the member's own device.

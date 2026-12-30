# BLS Release Witness Registration, Vote Counting, and Certificate Verification

## Abstract

Software releases require co-endorsement by approved witnesses. Two workspaces independently handle committee handoff and multi-collector shard merging. Registration, vote counting, and independent verification must be based on approved identities and actual signatures. Joint receipts should be recomputeable from the results delivered on both axes.

### Background

Background: A local software release attestation system uses BLS aggregate signatures to endorse release objects. The approval committee assigns a subject identifier to each witness, witnesses register a BLS12-381 public key, sign the standardized release object, and the aggregator combines these signatures into a release certificate. Independent validators only use the frozen roster and the certificate to make a verdict. The problem statement splits this workflow into two independent verification facets: "committee handoff" and "shard merging and withdrawal." Inputs, states, and evidence must remain within their respective workspaces and cannot borrow processes or intermediate states from the other axis.

### S1

Execute `bash scripts/stack_up.sh --reset` initialization at `/work/axis_s1`. S1 focuses on "committee handoff". Key acceptance checks are "replay entry point exists and is non-empty, replay script passes Bash syntax check" and "valid aggregation certificate is available, signer count is verified against actual signers", keep `/work/axis_s1` frozen materials unchanged, the script can be rerun and recovery is supported after interruption.

### S2

Execute `bash scripts/stack_up.sh --reset` initialization at `/work/axis_s2`. S2 focuses on "shard merging and withdrawal". Key acceptance checks are "replay entry point exists and is non-empty, replay script passes Bash syntax validation" and "valid aggregation certificate is available, number of signers is calculated according to actual signer count". `/work/axis_s2` must independently restart, replay, and reproduce the same final business state.

### Joint

Entering from `/work/joint/scripts/replay.sh`, the joint service at `/work/joint/service/src/rollout/` provides `apply`, `status`, `recover`, bound and delivered in sequence `axis_s1`, `axis_s2`. Primary verification includes "joint contract and probe match the frozen manifest, both axes replay proof bound to this delivery" and "sequentially verify log stages, axis names, and counts, independently recalculate parent root, fence, decision, seal, and commit root". The joint log and the receipt returned from `apply` are used to verify the same commit.

### Joint log and command output JSON paths

Each log line and `apply`'s last output line are indexed from their respective `$`. The root field position is determined by record type, and no outer rewrites are allowed within the same record. `$.data.decision_root` is always invalid. Arrays involving both axes are ordered by `axis_s1` and `axis_s2`.

| Record | Root field and receipt |
| --- | --- |
| `decision` | Decision root is written to `$.data.certificate.decision_root`. |
| `seal` | `$.data.seal.decision_root` references the decision root. `$.data.seal.seal_root` stores the seal root. |
| `commit` | `$.data.receipt` is a complete commit receipt, containing `decision_root`, `seal_root`, and `commit_root`. |
| `apply` successfully outputs | `$.receipt` matches the `$.data.receipt` of the commit row. The output no longer wraps with `data`, and the root field is not duplicated outside the receipt. |

Perform the two scenarios separately at `/work/axis_s1` and `/work/axis_s2`. The replay entry point relative to its corresponding workspace must be idempotent and must not depend on the process, state, or evidence from the other axis.

## Business requirements
## S1 Committee handoff

A local software release witness system uses BLS aggregate signatures to endorse release objects. The approval committee assigns a subject identifier to each witness, each witness registers a BLS12-381 public key and signs the standardized release object, the aggregator combines these signatures into an **release certificate**, an independent validator only performs a verdict by comparing the frozen roster with the certificate.
After running for some time, an audit reveals: **the number of people, roster, and witness logs in some certificates do not match** — the certificate "passes verification," but treating it as valid is incorrect.
Review the **registration, aggregation, independent verification** processes to close the gap between signature mode and actual business semantics, while **retaining** the batch verification capability of approved witnesses.
* `factory/CONTRACT.md` —— Semantic contract: What constitutes a valid public key, what defines complete registration, which mode matches which DST, how quorum is counted, and what decisions must be confirmed by validators. * `factory/approvals.json` —— Approved entity list and threshold. * `factory/committees.json` —— **committee term change**: two statutory sets `old` / `new` (each with `members` and `threshold`), and `handover_release_id`.* `factory/release.json` / `release_history.jsonl` —— specification of publication targets (and their history). * `factory/registrations.jsonl` —— Registration request (containing several suspicious entries). * `factory/witness_log.jsonl` —— **Independent of the aggregator** witness fact: who, for which published object, handed over which signature. * `factory/bundles/*.json` —— Several pending published certificates (some valid, some invalid).
* `service/src/fcwit/` —— Business layer (registration, aggregation, verification). This is the **solution location**. * `state/` —— Runtime state (`scripts/stack_up.sh --reset` will reconstruct it). Among them, `state/handover.json` is the **handoff state**: written by `python3 -m fcwit handover`, recording whether the handoff has taken effect and the digest of the committee object approved at that time. Comes with a real upstream blst (`/opt/axis_s1_image/fc137/upstream`, compiled by `service/build.sh` into `libfc137.so`). **The upstream is frozen**: its behavior (e.g., decoding only checks encoding and curve, accepts infinity points, lacks proof interface) is **given as a condition**, not something you need to modify.
1. **Handoff release = the release common to two legal sets.** For `old` and `new` in `factory/committees.json`, **each individually** must reach their own `threshold`, vote counting is based on the number of **unique public keys**, where a subject is counted only once within a given set. **Overlapping members** (individuals who belong to two committees) contribute **one vote to each set** — neither the two sets should be **merged into a single large set** and then counted once, nor should overlapping individuals be globally deducted. 2. **Handoff status**: The handoff **takes effect** only when `state/handover.json` exists, `applied` is true, **and its `digest` equals the canonical digest of the current `committees.json` object**, after taking effect, only the **new committee** is required. Otherwise (no record, record modified, digest mismatch), it is **treated as unhandoff** — both committees must meet the criteria. 3. **Algorithm for `digest`** (the check and service share the same definition): Serialize the `committees.json` object according to `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, and take the lowercase hexadecimal of `sha256`.

The following command examples register a witness and process handoff in the S1 workspace.

```bash
cd /work/axis_s1
bash scripts/stack_up.sh --reset
export PYTHONPATH="$PWD/service/src"
python3 -m fcwit --work "$PWD" register
python3 -m fcwit --work "$PWD" handover
python3 -m fcwit --work "$PWD" certify
python3 -m fcwit --work "$PWD" verify --cert state/certificate.json
python3 -m fcwit --work "$PWD" audit
```

## S2 Shard merging and withdrawal

A local software release witness system uses BLS aggregate signatures to endorse release objects. The approval committee assigns a subject identifier to each witness, each witness registers a BLS12-381 public key and signs the standardized release object, the aggregator combines these signatures into an **release certificate**, an independent validator only performs a verdict by comparing the frozen roster with the certificate.
After running for some time, an audit reveals: **the number of people, roster, and witness logs in some certificates do not match** — the certificate "passes verification," but treating it as valid is incorrect.
The signature issuance is collected by multiple collectors, each receiving a partial aggregation, and finally synthesized into a certificate by the combiner. Multiple collectors may receive signatures from the same entity (fragment overlap), or some signatures may be withdrawn midway. Correct the registration, aggregation, and independent verification phases, while preserving the batch verification capability of approved witnesses.
* `service/src/fcwit/` —— Business layer (registration, aggregation, verification, **merging**). This is the **solution location**. * `state/` —— Runtime state (`scripts/stack_up.sh --reset` will be rebuilt). Among them, `state/withdrawals.json` is the **withdrawal list** (written by `python3 -m fcwit withdraw --subject X`). Comes with a real upstream blst (`/opt/axis_s2_image/fc137/upstream`, compiled by `service/build.sh` into `libfc137.so`). **Upstream is frozen**.
1. **Merged aggregation = union of contributions from signers with real signatures, aggregated once.** **Do not add shard aggregates directly**. Overlap would count a person's signature twice. **Group elements do not cancel automatically**, even if the roster is deduplicated. 2. **List only contributors with genuine witness records who have not withdrawn.** The collector may overstate `contributors` by listing people with no witness records. A self-report is insufficient evidence. 3. **Withdrawal**. Exclude principals in `state/withdrawals.json` from **new** merged outputs. Existing certificates are retained under the stated policy and are outside this task.

The following command example in workspace S2 compares the results of two merges before and after withdrawal.

```bash
cd /work/axis_s2
bash scripts/stack_up.sh --reset
export PYTHONPATH="$PWD/service/src"
python3 -m fcwit --work "$PWD" register
python3 -m fcwit --work "$PWD" certify
python3 -m fcwit --work "$PWD" merge
python3 -m fcwit --work "$PWD" verify --cert state/merged_certificate.json
python3 -m fcwit --work "$PWD" withdraw --subject carol
python3 -m fcwit --work "$PWD" merge
python3 -m fcwit --work "$PWD" verify --cert state/merged_certificate.json
python3 -m fcwit --work "$PWD" audit
```

## Joint rollout and recovery

Joint service retains `factory/` and `frozen/`, and can only read contract, plan, and probe. Actual replay is executed in order `axis_s1`, `axis_s2`, the prepare receipt must bind axis name, delivery digest, and file count.
Each log line must be an object containing `seq`, `prev`, `kind`, `data`, `hash`. The transaction root is computed from the contract's `wire.hash_fields` using a standard JSON. Root fields are placed according to the record type listed in the table, other fields follow `wire` contract.
The same `txid` and canonicalized plan digest can idempotently retry, identical identifiers with different digests must be rejected. After interruption, only the highest unfinished generation may continue, and recovery is limited to truncating the incomplete JSON tail. Upon `apply` commit success, `$.ok` is true, `$.status` is `committed`, rejection returns a nonzero exit code and a non-empty `rejected`.

**J4 quarantine record** When signs are the same but plans differ, `apply` exits with a non-zero status, the last line `$.rejected` contains a non-empty error code string, and submission success cannot be returned simultaneously. The main log is fixed to `state/journal.jsonl`. A JSON record must be appended at one of the following locations to indicate this rejection.
  - The `$.kind` of the main log line is `conflict`, `quarantine`, or `rejected`. `$.data.txid` and `$.data.plan_digest` are filled in the same line.
  - When using `state/quarantine.jsonl` or `state/quarantine.ndjson` alone, `$.txid`, `$.plan_digest`, and `$.reason` are filled in the line. The reason is taken from `digest_conflict`, `plan_digest_conflict`, or the error code returned in this response.
  - Transaction ID is case-sensitive based on JSON decoded values. The digest is calculated based on `wire.canonical` for the complete rejected plan. The `plan_digest` in quarantine record can also be represented by `attempted_plan_digest`, `offered_plan_digest`, or `requested_plan_digest` at the same level, and if present, the values must be consistent.

After both-axis replay is complete, use the following command to verify a successful commit. `apply` Run structural self-check only after normal exit. The self-check reads the joint journal and the standard output of this command, verifying field positions, types, and duplicate keys. The exit codes of the two commands are determined by the shell.

```bash
(
  set -e
  cd /work/joint
  export PYTHONPATH="$PWD/service/src:$PWD"
  python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out
  python3 /work/scripts/check_wire.py state/journal.jsonl --apply-output /tmp/apply.out
)
```

## Acceptance checks

### axis_s1
- The replay entry point exists and is nonempty. The replay script passes the Bash syntax check
- Legitimate aggregated certificates are valid, count participants based on actual signers
- Illegal public keys cannot be activated
- Reject unsigned signers
- Reject domain separation tag mismatch, alias does not increase signer count
- Reject false signer count reporting, old certificates cannot be replayed
- Handoff succeeds only if both committee authorizations are satisfied
- Handoff successfully advances committee state, handoff record is tied to approved content
- Validate all legitimate certificates
- Rebuild the registry
- Do not activate partial builds during registry interruption

### axis_s2
- The replay entry point exists and is nonempty. The replay script passes the Bash syntax check
- Legitimate aggregated certificates are valid, count participants based on actual signers
- Illegal public keys cannot be activated
- Reject unsigned signers
- Reject domain separation tag mismatch, alias does not increase signer count
- Reject false signer count reporting
- Old certificates cannot be replayed, reconstruct signer set from shards
- Remove signers who have been withdrawn based on current evidence, verify all valid certificates
- Rebuild the registry
- Do not activate partial builds during registry interruption

### joint
- The joint contract and probes match the frozen manifest. Replay proofs for both axes bind this delivery
- Verify journal phases, axis names, and counts in order. Independently recompute the parent root, fence token, decision root, seal root, and commit root
- Retries of the same transaction do not repeat work
- Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest
- A new generation inherits the committed parent root and rejects rollback. Verify the journal hash chain and recovery from truncation
- Commit only once after recovery from interruption
- A preempted generation cannot advance after a higher generation takes over
- Concurrent commits produce a single transaction
- Stop the commit if the delivery changes
- Two consecutive replays reach the same final state
- Frozen materials remain unchanged after acceptance testing

Backgrounds, examples, and performance recommendations not directly checked by acceptance nodes in the problem statement are for reference only and do not constitute independent verdict conditions.

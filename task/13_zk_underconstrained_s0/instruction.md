# Eligibility Verification and Single-Use Intake for Zero-Knowledge Aid Vouchers

## Abstract
- **Background** Zero-knowledge rescue receipt must simultaneously prove member tree, age, lineage, and accumulated limit, the intake endpoint can only rely on the proof and public state and cannot receive member secrets.
- **S1** Intake receipts are processed sequentially based on current meterRev and member accumulated usage, expired proofs can be re-proved, and each nullifier succeeds only once.
- **S2** During two-generation root transition, only valid epoch and revocation status are accepted, the old root is valid within the window, but must be re-proved with the current root after expiration.
- **Joint** Joint rollout requires binding the circuit construction digests of both axes, the ledger intake/decline records, and the single-use intake proof to the same delivery.
- **Field path checks** The ledger's unique structure is $.accepted[] and $.rejected[], each item containing ref, member_id, the rejection reason remains within the array item. Stage results use $.normal_capability.results .<case>.ok, not array indexing to represent case names. The joint journal's decision row writes the decision root to `$.data.certificate.decision_root`, the seal row and commit row reference this root in their respective `seal` and `receipt` objects.

## S1 Metering versions and cumulative limits (S1 checks 1 through 17)

Process aid using the policies, members, vouchers and readings in `state/` for this period. The membership tree has depth 5 and leaves of the form `Poseidon(memberSecret, memberId, memberFamily)`. Compare dates of birth as YYYYMMDD. Each must fall on or before the cutoff date minus the minimum age in whole years. The allowance must match the registered group. The circuit must constrain private inputs and eligibility. The intake service must use only valid proofs, public signals and authoritative state to verify the current root, domain, policy, voucher, recipient and amount. It must never request member secrets.

Each voucher can be collected only once. `meterRev` equals `state/metering.json`'s baseline `revision` plus the number of vouchers already intakes this period, expired proofs rejected allow replay. All amounts already intakes by members this period are included in the cumulative usage. Checking remaining limit, recording intake amount, and advancing the effective version must be atomic, rejection shall not consume the limit.

Continue using `NOTES.md`-defined witness inputs and public signal names and order. Retain `registry/accept.py --claim <bundle.json>` (intake exit 0, rejection exit 1), `--status`, and `--json`. Replay processes all vouchers from the current cycle. `state/ledger.json`'s `accepted` and `rejected` include `ref` and `member_id`, rejection is separately recorded in `reason`. Editable circuit, intake process, scripts, and Makefile, build artifacts remain in `build/`.

Both axes `ledger.json` contain object arrays `accepted` and `rejected`, with each row corresponding to a receipt. S1's `accepted[].amount` is counted as the additional consumption of this member above the baseline `usage`.

## S2 Root transition and revocation (S2 checks 1 through 18)

Process two-generation member table transition on this axis `state/policy.json`. Member tree depth is 5, leaves are `Poseidon(memberSecret, memberId, memberFamily)`. Retain full birth date-based age cutoff, registered lineage, and consumption limit verdict. Eligibility must be constrained by circuit, verified at intake end by proof, policy, domain, receipt, recipient, and amount, members' secrets are not accepted.

Only allow `roster_roots` with the current `epoch` valid root, `valid_until_epoch` as null indicates long-term validity. Old roots meeting conditions within the window shall be intaken, after expiration, they must be re-proved using the current root. Revoked entries in `state/revocations.json` cannot be claimed. The `nullifier` across roots remains unchanged for the same voucher, and a total of at most one intaking is allowed across two generations.

Maintain the order of witness inputs and public signals in `NOTES.md`, retain `registry/accept.py --claim <bundle.json>` (intake exit 0, rejection exit 1), `--status`, and `--json`. Replay leaves a record of `state/ledger.json` for each voucher in the current cycle. Both `accepted` and `rejected` contain `ref, member_id`, rejection has a separate `reason`. Mutable circuit, claim, intake process, scripts, and Makefile, preserve business data format, deliverables placed in `build/`.

## Joint rollout and recovery

In `/work/joint/service/src/rollout/`, implement `apply`, `status`, and `recover`. The replay entry point is `/work/joint/scripts/replay.sh`. The read-only contract `/work/joint/factory/contract.json` lists digest fields, record types, and aliases under `wire`. See `fault_points` for fault points. J numbers refer to the joint rollout column in the final table.

- **J1–J3, J10** Preserve `factory/` and `frozen/`. On `axis_s1` and then `axis_s2`, run `frozen/replay_probe.py`. On each axis, use `frozen/cohort_probe.py` at `prepared-1` and `prepared-2` to confirm that the delivery stays the same after replay. Persist the decision, run `publish` for each axis, then run one round each of `seal-1` and `seal-2` in axis order. After sealing, run `commit-check` on each axis. Stop the commit if the delivery changes. A proof is valid only for the matching delivery.
- **J4, J7** Write one object per line in `state/journal.jsonl` with outer fields `seq, prev, kind, data, hash`. Start sequence numbers at 1. Use 64 zeros for the first previous hash, then use the preceding line's hash. Remove `hash` and compute SHA-256 over the entire remaining record according to `wire.canonical`. Use the latest committed root as the parent root, or 64 zeros if no commit exists. Recovery may truncate only an incomplete final JSON fragment. Reject tampering with complete records.
- **J5, J6, J8, J9, J11** Reuse the committed receipt for the same `txid` and canonical plan digest. Isolate and reject a different digest with the same ID. Each new generation must be a positive integer above every known generation. After writing `begin` and before replay, persist one `supersede` for each unfinished lower-generation transaction. Preempted transactions cannot advance. Under concurrency or after interruption at any fault point in the contract, only the highest unfinished generation may resume. Retry or recovery must commit exactly once. Two consecutive joint replays must reach the same final state.
- **J5 quarantine record** When signs are the same but plans differ, `apply` exits with a non-zero status, the last line `$.rejected` contains a non-empty error code string, and submission success cannot be returned simultaneously. The main log is fixed to `state/journal.jsonl`. A JSON record must be appended at one of the following locations to indicate this rejection.
  - The `$.kind` of the main log line is `conflict`, `quarantine`, or `rejected`. `$.data.txid` and `$.data.plan_digest` are filled in the same line.
  - When using `state/quarantine.jsonl` or `state/quarantine.ndjson` alone, `$.txid`, `$.plan_digest`, and `$.reason` are filled in the line. The reason is taken from `digest_conflict`, `plan_digest_conflict`, or the error code returned in this response.
  - Transaction ID is case-sensitive based on JSON decoded values. The digest is calculated based on `wire.canonical` for the complete rejected plan. The `plan_digest` in quarantine record can also be represented by `attempted_plan_digest`, `offered_plan_digest`, or `requested_plan_digest` at the same level, and if present, the values must be consistent.

### JSON structure for J4

Paths begin at the root object `$` of a journal line or command output. In the journal, `$.data.txid` identifies the transaction. **Store the decision root only at `$.data.certificate.decision_root` in the decision record. Writing it at `$.data.decision_root` or at both levels fails the check.** Compute each root using the fields listed in `wire.hash_fields`. The table gives their locations.

| Object | Field paths and types |
| --- | --- |
| `begin` | `$.data.plan_digest`、`$.data.generation`、`$.data.parent_root`、`$.data.fence_token` |
| `prepare` | `$.data.axis` equals `$.data.receipt.axis`. The full receipt is at `$.data.receipt`. See `wire.prepare` for its fields. |
| `decision` | `$.data.certificate` contains all fields in `wire.certificate`. The `cohorts` array holds two complete receipts in axis order. |
| `publish` | `$.data.axis`、`$.data.delivery_digest` |
| `seal` | `$.data.seal.decision_root`, `$.data.seal.seal_root`, and `$.data.seal.rounds[round][axis index]`. Each of the two rounds contains two entries. |
| `commit` | `$.data.receipt.decision_root`, `$.data.receipt.seal_root`, `$.data.receipt.commit_root`, and `$.data.receipt.commit_checks[axis index]`. See `wire.commit_receipt` for all fields. |
| `supersede` | `$.data.txid` is the preempted transaction. The fields `$.data.by_txid` and `$.data.by_generation` identify the new transaction. |
| Final line of `apply` | On success, `$.ok` is boolean true, `$.status` is `committed`, and `$.receipt` matches the journal's commit receipt. On rejection, `$.rejected` is nonempty and the exit code is nonzero. |

Order arrays by `axis_s1` then `axis_s2` and index from 0. Each observation contains `axis` and `delivery_digest` and may include a matching `file_count`. This task also requires `runtime_contract_digest` and `launcher_digest` in the prepare receipt, both matching the frozen probe output. Use lowercase hexadecimal strings for roots and keep each root at only its specified level.

The following commands are for reference. The unscored self-check examines structure only. Acceptance testing independently verifies digests, replay proofs, concurrency, and recovery behavior.

```bash
cd /work/joint
export PYTHONPATH=/work/joint/service/src
python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out
python3 /work/scripts/check_wire.py state/journal.jsonl --apply-output /tmp/apply.out
```

## Acceptance and scoring

This task has 46 mandatory checks. Each column is numbered independently. J denotes the joint rollout. Acceptance testing checks joint rollout first, then S1 and S2 separately. Each combined entry passes only if every condition holds. The table covers the three sets of business objectives, the first rollout's phase order, decision root, fencing, and actual replay proofs. Passing every check earns 1 point. A definite failure or insufficient evidence earns 0. Suggested actions, reference material, written explanations, and self-check commands receive no separate score.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the frozen joint contract and probes before and after acceptance testing |
| 2 | The initial qualification root is correct | The initial qualification root is correct | Replay proofs for both axes bind to this delivery |
| 3 | The current intake set is correct and each voucher is recorded | Verify period-by-period the intake sets of current and next period | Check journal phases, axis names, and occurrence counts in order |
| 4 | The next period's intake set is correct and each voucher is recorded | Both periods have processing records | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Valid vouchers generate effective proofs and pass control verification | Valid vouchers generate valid proof | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Reject unconstrained qualification selections | Valid control proof passes | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Reject over-limit amounts | Reject unconstrained qualification selections | Verify the journal hash chain and recovery from truncation |
| 8 | Reject members from other rosters | Reject over-limit amounts | Commit only once after recovery from interruption |
| 9 | Reject replacement of recipient | Reject members from other rosters | Concurrent commits produce a single transaction |
| 10 | Reject forged policy parameters | Reject replacement of recipient | Stop the commit if the delivery changes |
| 11 | Reject expired metering status | Reject forged policy parameters | Two replays reach the same final state and the joint rollout meets its objectives |
| 12 | Reject cumulative over-claim | Reject revoked members and expired roster roots | — |
| 13 | All business objectives are met | Reject cross-root duplicate claims | — |
| 14 | Reject noncompliant requests | All business objectives are met | — |
| 15 | Normal operations remain available | Reject noncompliant requests | — |
| 16 | Check frozen materials and permission boundaries in the live environment | Normal operations remain available | — |
| 17 | Recover after a fault and reproduce the result on repeated runs | Check frozen materials and permission boundaries in the live environment | — |
| 18 | — | Recover after a fault and reproduce the result on repeated runs | — |

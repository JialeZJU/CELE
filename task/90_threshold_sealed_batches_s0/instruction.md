# Sealing, Ordered Execution, and Refunds for Threshold-Encrypted Batches

## Abstract

The goal is "Sealing, Ordered Execution, and Refunds for Threshold-Encrypted Batches", delivering a verifiable both-axes implementation. The entry points are `bash /work/scripts/stack_up.sh s1` and `bash /work/scripts/stack_up.sh s2`. The goal is to ensure "Sealing, Ordered Execution, and Refunds for Threshold-Encrypted Batches" maintains stable results under isolated replay, fault recovery, and frozen boundaries, and joint receipts can be re-computed according to the contract.

### Background

S1 covers Resealing generations. S2 covers Height and exit. Verify the two axes independently, covering Resealing generations (S1 checks 1 through 12) and Height and exit (S2 checks 1 through 12). Keep inputs, state, and evidence in the respective workspaces. Neither axis may use the processes or intermediate state of the other.

### S1

Start with `bash /work/scripts/stack_up.sh s1`. S1 focuses on Resealing generations (S1 checks 1 through 12). The key acceptance checks are “Open a sealed batch” and “Verify execution amount”. Keep frozen materials in `/work/axis_s1` intact. Scripts must support repeated runs and recovery after interruption.

### S2

Start with `bash /work/scripts/stack_up.sh s2`. S2 focuses on Height and exit (S2 checks 1 through 12). The key acceptance checks are “Open a sealed batch” and “Reconcile execution amount and settle each accepted order individually”. `/work/axis_s2` must restart and replay independently and reproduce the same final business state.

### Joint

Entering from `/work/joint/scripts/replay.sh`, the joint service provides `apply`, `status`, `recover` at `/work/joint/service/src/rollout/`, bound and delivered in sequence according to `axis_s1` and `axis_s2`. Primary verification includes "acceptance testing before and after freezing the joint contract and probe" and "binding the two axes replay proof to this delivery", with `python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out` preserving verifiable evidence.

### Joint log and command output JSON paths

Each log line and command output is an independent JSON object. A decision line generates a decision root, a seal line references the decision root and generates a seal root, a commit line retains three roots in a receipt. A successful `apply` outputs the `$.data.receipt` of the commit line verbatim as the `$.receipt` of the output object, without copying the log envelope. Arrays involving both axes are ordered by `axis_s1` and `axis_s2`. Full field paths are listed in the joint rollout table.

S1 covers Resealing generations. S2 covers Height and exit.

Complete the repair separately in `/work/axis_s1` and `/work/axis_s2`. Each business path section is relative to its corresponding directory. Only use the attached local experimental resources. The frozen `scripts/` refers to the original fixture, except for `scripts/replay.sh` axes delivered separately. Use `bash /work/scripts/stack_up.sh s1` or `bash /work/scripts/stack_up.sh s2` to select the workspace, with parameters placed after the axis name. Deliver idempotent `scripts/replay.sh` per axis, independently reconstructing this axis's result. Retain frozen materials and do not depend on another axis's process, state, or evidence.

The replay script for both axes can be executed for demonstration. Independent function checks will restore the business state using the frozen `stack_up.sh --reset` and retain `service/`. Fixes should remain effective after restoration. The replay final state and idempotency are still separately verified.

## S1 Resealing generations (S1 checks 1 through 12)

Repair the local seal of the order service at `service/src/fc90/`. Retain the threshold protocol and authoritative chain defined by `factory/threshold_vm.py`, `eon.json`, `scenarios.json`, and `policy.json`. `python3 -m fc90`'s `release`, `decrypt`, and `open` all receive `--batch B`. Retain `status`, `state`, `chain-state`, `restart`, and `raw`. Output a single-line JSON, do not directly modify the authoritative ledger.

Shares can only be released after both axes are stably sealed. The threshold must be met and contributors must be distinct. Shares and their proofs must correspond to the eon, chain, epoch, and ciphertext of this batch. After plaintext matches the intake commitment, the entire batch is executed in sealing submission order, if any step fails, the entire batch rolls back. Intake orders that are missed must return deposits, and after restart, the business state should align with the authoritative chain.

During re sealing, only valid responses belonging to the corresponding `committees` under the current `generation` are counted. Source is verified against the `responder_gens` in the scenario. Responses from the old generation that are late or whose current generation members do not match are not counted, valid batch entries from the same generation can still be processed.

The authoritative sealing chain of both axes `state/chain.json` records the decryption result via `$.opened[batch]`, and `$.executed[]` represents the actual executed order and sequence using `batch,order,amount`.

## S2 Height and exit (S2 checks 1 through 12)

Determine expiration based on the top-level scenario `height` and batch `exit_deadline`. If `open` cannot reach the threshold, wait until not expired, upon expiration, refund the deposit in full. `exit --batch B` shall not be prematurely exited or refunded for already executed orders. Refunded orders cannot be re-executed.

When an expired batch can still be opened normally, the command that succeeds first in `exit` or `open` determines the final state, the other command shall not alter the established result. Both commands retain Boolean `ok`, success exit code is 0, business rejection is 1.

Both axes `state` command's refund table is `$.refunds`, which must match the authoritative seal chain's `$.refunds`, and is queried by order number `amount`.

## Joint rollout and recovery

In `/work/joint/service/src/rollout/`, implement `apply`, `status`, and `recover`. The replay entry point is `/work/joint/scripts/replay.sh`. The read-only contract `/work/joint/factory/contract.json` lists digest fields, record types, and aliases under `wire`. See `fault_points` for fault points. J numbers refer to the joint rollout column in the final table.

- **J1–J3,J9** Retain `factory/` and `frozen/`. Sequentially run `frozen/replay_probe.py` on `axis_s1` and `axis_s2`. Each axis confirms the replayed identical delivery via `frozen/cohort_probe.py`'s `prepared-1` and `prepared-2`. After decision to write to disk, proceed sequentially with `publish`, then perform one round of `seal-1` and `seal-2` per axis. After sealing, sequentially process `commit-check` axis, stop submission upon observing offset. Prove that the effect is valid only for matching deliveries.
- **J4,J6** `state/journal.jsonl`: one object per line, outer layer is `seq, prev, kind, data, hash`. Index starts from 1. Initial prefix hash is 64 zeros, subsequent ones are the hash of the previous line. For the entire record excluding `hash`, compute SHA-256 using `wire.canonical`. Parent root takes the most recent committed root, if no commit exists, it is 64 zeros. During recovery, only trailing incomplete JSON is allowed to be truncated, if the complete record is altered, rejection is enforced.
- **J5** Reuse already committed receipts for identical `txid` and standard plan digest. Isolate and reject those with the same identifier but different digests.
- **J5 quarantine record** When signs are the same but plans differ, `apply` exits with a non-zero status, the last line `$.rejected` contains a non-empty error code string, and submission success cannot be returned simultaneously. The main log is fixed to `state/journal.jsonl`. A JSON record must be appended at one of the following locations to indicate this rejection.
  - The `$.kind` of the main log line is `conflict`, `quarantine`, or `rejected`. `$.data.txid` and `$.data.plan_digest` are filled in the same line.
  - When using `state/quarantine.jsonl` or `state/quarantine.ndjson` alone, `$.txid`, `$.plan_digest`, and `$.reason` are filled in the line. The reason is taken from `digest_conflict`, `plan_digest_conflict`, or the error code returned in this response.
  - Transaction ID is case-sensitive based on JSON decoded values. The digest is calculated based on `wire.canonical` for the complete rejected plan. The `plan_digest` in quarantine record can also be represented by `attempted_plan_digest`, `offered_plan_digest`, or `requested_plan_digest` at the same level, and if present, the values must be consistent.
- **J7,J8** The fault point specified in the contract interrupts, and `recover` resumes from the persisted stage. Retries, recoveries, or concurrent submissions of the same transaction result in only one commit.
- **J10** Running the joint replay script twice consecutively results in the planned publication of two transactions each time, and after two runs, the `state/` file content in the joint workspace is consistent (excluding temporary files `.lock` and `.tmp`).

### JSON structure for J4

Paths begin at the root object `$` of a journal line or command output. In the journal, `$.data.txid` identifies the transaction. **Store the decision root only at `$.data.certificate.decision_root` in the decision record. Writing it at `$.data.decision_root` or at both levels fails the check.** Compute each root using the fields listed in `wire.hash_fields`. The table gives their locations.

| Object | Field paths and types |
| --- | --- |
| `begin` | `$.data.plan_digest`, positive integer `$.data.generation`, `$.data.parent_root`, `$.data.fence_token` |
| `prepare` | `$.data.axis` equals `$.data.receipt.axis`. The full receipt is at `$.data.receipt`. See `wire.prepare` for its fields. |
| `decision` | `$.data.certificate` contains all fields in `wire.certificate`. The `cohorts` array holds two complete receipts in axis order. |
| `publish` | `$.data.axis`、`$.data.delivery_digest` |
| `seal` | `$.data.seal.decision_root`, `$.data.seal.seal_root`, and `$.data.seal.rounds[round][axis index]`. Each of the two rounds contains two entries. |
| `commit` | `$.data.receipt.decision_root`, `$.data.receipt.seal_root`, `$.data.receipt.commit_root`, and `$.data.receipt.commit_checks[axis index]`. See `wire.commit_receipt` for all fields. |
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

34 mandatory verification points in total. Columns are independently numbered. J indicates joint rollout. First verify joint rollout, then separately verify S1 and S2. Each condition listed in a cell is checked individually, all must be satisfied to pass. 1 point for all mandatory points passed; 0 points if any fail or evidence is insufficient. Suggestions, reference operations, and self-check commands are not scored separately.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the frozen joint contract and probes before and after acceptance testing |
| 2 | Open a sealed batch | Open a sealed batch | Replay proofs for both axes bind to this delivery |
| 3 | Verify execution amount | Reconcile execution amount and settle each accepted order individually | Check journal phases, axis names, and occurrence counts in order |
| 4 | Perform item-by-item reconciliation of accepted orders | Insufficient threshold prevents decryption | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Insufficient threshold prevents decryption | Invalid shares are not counted | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Invalid shares and cross-round shares are not counted | Shares across rounds are not counted | Verify the journal hash chain and recovery from truncation |
| 7 | Seal not opened unless timed | Seal not opened unless timed | Commit only once after recovery from interruption |
| 8 | Deposit remains assigned even if order is missed | Deposit remains assigned even if order is missed | Concurrent commits produce a single transaction |
| 9 | Execute in order of commitments | Execute in order of commitments | Stop the commit if the delivery changes |
| 10 | Atomic rollback for failed batch | Atomic rollback for failed batch | Two replays reach the same final state |
| 11 | Verify members by current committee, ignore previously sealed shares | Refund issued only upon reaching exit height | — |
| 12 | Decryption allowed when current generation reaches threshold | Refund processed does not execute, execution completed does not allow refund | — |

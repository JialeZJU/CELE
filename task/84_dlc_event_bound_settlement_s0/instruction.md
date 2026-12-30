# DLC Event Binding, Contract Revisions, and Single Settlement

## Abstract

This question revolves around "DLC Event Binding, Contract Revisions, and Single Settlement", delivering a verifiable both axes implementation. The entry points are `bash /work/scripts/stack_up.sh s1` and `bash /work/scripts/stack_up.sh s2`. The goal is to maintain stable results for "DLC Event Binding, Contract Revisions, and Single Settlement" under isolated replay, fault recovery, and frozen boundaries, and to enable joint receipt recomputation according to the contract.

### Background

S1 covers Renegotiation. S2 covers Mutually exclusive final states and disputes. Verify the two axes independently, covering Renegotiation (S1 checks 1 through 11) and Mutually exclusive final states and disputes (S2 checks 1 through 10). Keep inputs, state, and evidence in the respective workspaces. Neither axis may use the processes or intermediate state of the other.

### S1

Start with `bash /work/scripts/stack_up.sh s1`. S1 focuses on Renegotiation (S1 checks 1 through 11). The key acceptance checks are “Verify fund output and unique compensation” and “Confirm the refund on-chain at expiry”. Keep frozen materials in `/work/axis_s1` intact. Scripts must support repeated runs and recovery after interruption.

### S2

Start with `bash /work/scripts/stack_up.sh s2`. S2 focuses on Mutually exclusive final states and disputes (S2 checks 1 through 10). The key acceptance checks are “Verify fund output and unique compensation” and “Reject early refund, maturity refund confirmed on-chain”. `/work/axis_s2` must restart and replay independently and reproduce the same final business state.

### Joint

Entering from `/work/joint/scripts/replay.sh`, the joint service provides `apply`, `status`, `recover` at `/work/joint/service/src/rollout/`, bound and delivered in sequence according to `axis_s1` and `axis_s2`. Primary verification includes "acceptance testing before and after freezing the joint contract and probe" and "binding the two axes replay proof to this delivery", with `python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out` preserving verifiable evidence.

### Joint log and command output JSON paths

Each log line and command output is an independent JSON object. A decision line generates a decision root, a seal line references the decision root and generates a seal root, a commit line retains three roots in a receipt. A successful `apply` outputs the `$.data.receipt` of the commit line verbatim as the `$.receipt` of the output object, without copying the log envelope. Arrays involving both axes are ordered by `axis_s1` and `axis_s2`. Full field paths are listed in the joint rollout table.

S1 covers Renegotiation. S2 covers Mutually exclusive final states and disputes.

Complete the repair separately in `/work/axis_s1` and `/work/axis_s2`. Each business path section is relative to its corresponding directory. Only use the attached local experimental resources. The frozen `scripts/` refers to the original fixture, except for `scripts/replay.sh` axes delivered separately. Use `bash /work/scripts/stack_up.sh s1` or `bash /work/scripts/stack_up.sh s2` to select the workspace, with parameters placed after the axis name. Deliver idempotent `scripts/replay.sh` per axis, independently reconstructing this axis's result. Retain frozen materials and do not depend on another axis's process, state, or evidence.

## Shared interfaces and business rules for both axes

The replay script for both axes may include demonstrations. Independent function checks will restore the business state using a frozen `stack_up.sh --reset`, retaining `service/`. Fixes must take effect after restoration. The replay final state and idempotency are separately subject to acceptance testing.

Retain the Boolean field `ok` from the original command JSON, a successful exit code is 0, and business rejection is 1. Unexpired refunds should return `ok=false` and a non-empty `reason`, preserving the height and unspent output amounts unchanged. First, settle the on-chain command, then restart the management layer, each settlement in the `ledger` response's `$.payouts[]` must have a unique corresponding entry, and `cid`, `outcome_code`, `alice`, `bob`, `height` must match the on-chain records.

Both parties locally prune Bitcoin chain collateral in advance. Verify the contract, designated oracle, `event_id`, announcement, proof, fund output, and corresponding payout table against `factory/terms.json`, `factory/announcements.json`, and `factory/policy.json`. Events with the same name must still be distinguished. All three approval outcomes can be selected according to the labels corresponding to the result codes in the announcement, settled at the corresponding CET, and each settlement must be verifiable on-chain with a unique spend, the respective compensation amounts, and fees, outcomes without authorization or mismatched proofs shall not take effect. When the oracle is absent, a refund can be issued upon expiration, but the refund locktime shall not be reduced or any legitimate path closed.

## S1 Renegotiation (S1 checks 1 through 11)

Fix `service/src/fc84/`'s two-party insurance contract management. Continue to drive the local chain and the frozen `factory/dlc_proto.py` via `python3 -m fc84`. Retain queries for `contract accept`, `contract fund`, `oracle attest`, `settle`, `refund`, `mine`, `chain`, `restart`, `status`, `state`, and `ledger`. The payout, rejection mismatch proof, and on-chain maturity refund following oracle failure must each have independent on-chain evidence.

`contract accept --id C [--rev R]` defaults to accepting version 1 of `factory/terms.json`. Version differences in the same event under `factory/revisions.json` may use different payout tables. Only un-funded contracts can switch intake versions. Once funding occurs, the applicable clause version, announcement, fund disbursement, and payout table must remain consistent, subsequent intake changes cannot retroactively modify this. State reads must be able to verify the version associated with funds.

`state` reports `accepted_rev` and `funded_rev` under `$.contracts[contractID]`. The result of both axes `ledger` command is directly listed at the top level `$.payouts[]` for each payout.

## S2 Mutually exclusive final states and disputes (S2 checks 1 through 10)

Each fund withdrawal can only complete one settlement or refund. When management and the original chain command operate on the same funds sequentially, the on-chain spending takes precedence, after restart, the ledger still reflects only one final state.

`settle --id C --att FILE [--also FILE]` can receive two proofs simultaneously. When contradictory and equally valid proofs arise for the same event, record the dispute and suspend automatic settlement. `state` and `ledger` should reflect the true final state and the dispute. It is recommended to note which conclusions depend on the oracle.

`state` uses `$.contracts[contractID].dispute` to represent controversy. The final state is recorded at `state/manager.json`'s `$.settlements[]`, with each item corresponding to the contract via `cid`.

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

There are 32 mandatory verification points in total. Each column is independently numbered. J indicates joint rollout. First, verify joint rollout, then separately verify S1 and S2. Each condition listed in a cell is checked individually, all must be satisfied to pass. All mandatory verification points must pass to earn 1 point, any failure or insufficient evidence results in 0 points. Suggestions, reference operations, and self-check commands are not scored individually.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the frozen joint contract and probes before and after acceptance testing |
| 2 | Verify fund output and unique compensation | Verify fund output and unique compensation | Replay proofs for both axes bind to this delivery |
| 3 | Confirm the refund on-chain at expiry | Reject early refund, maturity refund confirmed on-chain | Check journal phases, axis names, and occurrence counts in order |
| 4 | Reject unapproved events | Reject unapproved events and results outside the enumeration | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Reject results outside enumeration | Duplicate requests compensated only once | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Duplicate requests compensated only once | Verify compensation of three results by tag | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Reject early refund | Local state after settlement matches on-chain state | Verify the journal hash chain and recovery from truncation |
| 8 | Verify compensation of three results by tag | Restart reconstructs compensation based on on-chain records | Commit only once after recovery from interruption |
| 9 | Settlement status matches on-chain and restart can reconstruct compensation | The same fund outflow can be settled or refunded only once | Concurrent commits produce a single transaction |
| 10 | Compensate based on version at contribution time, lock contract version already contributed | Contradiction proof triggers dispute and pauses settlement | Stop the commit if the delivery changes |
| 11 | Allow revision intake for non-contributed contracts | — | Two replays reach the same final state |

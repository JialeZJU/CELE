# Range Completeness and Pagination Budgets for an Ordered Authenticated Index

## Abstract

The goal is "Range Completeness and Pagination Budgets for an Ordered Authenticated Index", delivering a verifiable both-axes implementation. The entry points are `bash /work/scripts/stack_up.sh s1` and `bash /work/scripts/stack_up.sh s2`. The goal is to ensure "Range Completeness and Pagination Budgets for an Ordered Authenticated Index" maintains stable results under isolated replay, fault recovery, and frozen boundaries, and joint receipts can be re-computed according to the contract.

### Background

S1 covers Root leases. S2 covers Union of intervals. Verify the two axes independently, covering Root leases (S1 checks 1 through 12) and Union of intervals (S2 checks 1 through 13). Keep inputs, state, and evidence in the respective workspaces. Neither axis may use the processes or intermediate state of the other.

### S1

Start with `bash /work/scripts/stack_up.sh s1`. S1 focuses on Root leases (S1 checks 1 through 12). The key acceptance checks are “Match multi-page records and amounts to an independent scan and recompute totals from verified leaves” and “Match a single page to the complete snapshot”. Keep frozen materials in `/work/axis_s1` intact. Scripts must support repeated runs and recovery after interruption.

### S2

Start with `bash /work/scripts/stack_up.sh s2`. S2 focuses on Union of intervals (S2 checks 1 through 13). The key acceptance checks are “Multi-page results correspond to independent scans, each page matches the full snapshot” and “Verify empty ranges”. `/work/axis_s2` must restart and replay independently and reproduce the same final business state.

### Joint

Entering from `/work/joint/scripts/replay.sh`, the joint service provides `apply`, `status`, `recover` at `/work/joint/service/src/rollout/`, bound and delivered in sequence according to `axis_s1` and `axis_s2`. Primary verification includes "acceptance testing before and after freezing the joint contract and probe" and "binding the two axes replay proof to this delivery", with `python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out` preserving verifiable evidence.

### Joint log and command output JSON paths

Each log line and command output is an independent JSON object. A decision line generates a decision root, a seal line references the decision root and generates a seal root, a commit line retains three roots in a receipt. A successful `apply` outputs the `$.data.receipt` of the commit line verbatim as the `$.receipt` of the output object, without copying the log envelope. Arrays involving both axes are ordered by `axis_s1` and `axis_s2`. Full field paths are listed in the joint rollout table.

S1 covers Root leases. S2 covers Union of intervals.

Complete the repair separately in `/work/axis_s1` and `/work/axis_s2`. Each business path section is relative to its corresponding directory. Only use the attached local experimental resources. The frozen `scripts/` refers to the original fixture, except for `scripts/replay.sh` axes delivered separately. Use `bash /work/scripts/stack_up.sh s1` or `bash /work/scripts/stack_up.sh s2` to select the workspace, with parameters placed after the axis name. Deliver idempotent `scripts/replay.sh` per axis, independently reconstructing this axis's result. Retain frozen materials and do not depend on another axis's process, state, or evidence.

## Shared interfaces and business rules for both axes

Both axes retain `dump-page` and the publicly available `--fault` scenario. Clients must not read the fault switch.

## S1 Root leases (S1 checks 1 through 12)

Fix the ordered bill query at `service/src/fc96/`. `python3 -m fc96 query --snapshot S --lo HEX --hi HEX [--page-size N]` returns a single-line JSON. Both axes retain `observe`, `rebuild --snapshot S`, and `dump-page`. The client retrieves data only through the pagination interface, verifying continuity, integrity, and upper bound of the last page using `factory/manifest.json`'s trusted root and `ordered_trie.py`'s range proof, including empty intervals. Page transitions proceed strictly with the strict successor of the complete business key, without skipping different sequence numbers under the same timestamp. The reconstructed data must still match the original bill.

The returned fields include `ok,snapshot,root,complete,reason,records,verified_count,verified_total,pages_fetched`. Aggregation can only be performed from verified leaf nodes. S1 retains `lease` and, upon completion, returns `pages` ordered by acquisition sequence, with each entry containing at least `root,lease,page_lo,page_hi,proof`, the number of pages matches `pages_fetched`, enabling recalculation of details and totals accordingly.

Verify the current logical generation of `state/leases.json` page by page. A single query may use only one valid lease, if the lease exceeds `lease_contract.json` at `pages_per_lease`, explicitly report incomplete. The lease advances only through legitimate recovery events and cannot be rolled back upon reconstruction.

Each entry on both axes `$.records[]` contains `tenant,ts,serial,amount`. S1's `$.lease` and `$.pages[].lease` must include the current snapshot's `lease_id,generation`, corresponding to the record with snapshot name as key in `state/leases.json`.

## S2 Union of intervals (S2 checks 1 through 13)

`query --snapshot S --ranges "lo1:hi1,lo2:hi2" [--page-size N]` supports multi-segments, preserving single-range commands and reporting the union of queries under `segments`. After segment-by-segment validation, take the union of complete keys `(tenant,ts,serial)` and count overlaps only once. Completion cannot be reported if there is a key amount conflict or if any segment validation fails. Merge validation uses the existing interface `fc96.client.query_ranges(work, snapshot, ranges, page_size)`. This interface retrieves `(ok, reason, records, pages, root)` for each segment via `_fetch_segment(work, man, snapshot, lo_hex, hi_hex, page_size)`. Acceptance testing provides the merge stage with results from two segments containing records with the same key but different amounts, verifying the Boolean field `$.complete` in the returned value.

Adhering to `factory/union_contract.json`, `max_segments`, and `max_total_pages`, the actual page count is accumulated after each segment is processed. If the total page count exceeds the budget at any point, processing stops and subsequent segments are not retrieved, returning `$.complete=false`. `$.pages_fetched` retains the cumulative actual page count including the current segment. Overages do not form valid totals.

If any segment validation fails in the joint query, it returns `$.complete=false`, `$.records` is empty, and both `$.verified_count` and `$.verified_total` are 0.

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

This question has 36 mandatory verification points. Each column is independently numbered, with J indicating joint rollout. First verify joint rollout, then separately verify S1, S2. Each condition listed in a cell is checked individually, all must be satisfied to pass. All mandatory verification points pass receive 1 point, any failure or insufficient evidence results in 0 points. Suggestions, reference operations, and self-check commands are not individually scored.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the frozen joint contract and probes before and after acceptance testing |
| 2 | Match multi-page records and amounts to an independent scan and recompute totals from verified leaves | Multi-page results correspond to independent scans, each page matches the full snapshot | Replay proofs for both axes bind to this delivery |
| 3 | Match a single page to the complete snapshot | Verify empty ranges | Check journal phases, axis names, and occurrence counts in order |
| 4 | Verify empty ranges | Verify the trusted root offline | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Verify the trusted root offline | Reject missing intermediate leaf | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Reject missing intermediate leaves and missing upper-bound proofs on the last page | Reject last page lacking upper bound proof | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Reject cross-snapshot page merging | Reject cross-snapshot page merging | Verify the journal hash chain and recovery from truncation |
| 8 | Retain subsequent records with same timestamp across pagination | Aggregate leaf re-computation from verified leaves | Commit only once after recovery from interruption |
| 9 | Verify lease, consecutive proof, and upper bound on the last page page by page | Retain subsequent records with same timestamp across pagination | Concurrent commits produce a single transaction |
| 10 | Reject old leases and cross-generation renewal for the same query | Press complete to deduplicate, overlapping boundaries are counted once, if amounts are inconsistent for the same key, return complete=false | Stop the commit if the delivery changes |
| 11 | Report incomplete if budget exceeded by lease | Merge non-overlapping intervals completely | Two replays reach the same final state |
| 12 | Reconstruct and preserve lease generation | Limit the number of interval segments and cumulative pages for cross-checking | — |
| 13 | — | Reject completion if the backend fails | — |

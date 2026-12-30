## Abstract
Verify the real proof of VDF task group work, retain the final state and one notification, and correctly resolve parent task dependencies.

## Background
Coordinator and worker listen on 9500–9502, must use the mirrored `chiavdf` and independently validate Wesolowski's proof. `factory/jobs.json`, `policy.json`, and fault injection define the challenge, discriminant, and workload.

## S1
Only accepts matching approved challenges, discriminants, initial metadata, and iteration count satisfying `form_size` / `proof_max_bytes`, and conforms to `blob_hex`. Existing `completed` jobs cannot be altered by late invalid commits, valid repetitions can only be idempotent confirmations. `GET /jobs/<id>`'s `$.status` is a string, `$.notifications` is S1, representing the number of completion notifications per job, a non-negative integer, and restarts still allow retrieval of original outputs.

## S2
`depends_on`: Non-empty tasks can only use the valid results of completed parent tasks. The dependency challenge is `SHA256(dependency_domain || 0x00 || parent_job_id || 0x00 || parent_y || business_id)`, and `parent_y` takes the first 100 raw bytes of the parent proof. Downstream tasks cannot proceed if the parent result is not ready, independent tasks still run. A successful artifact is directly returned as binary.

## Joint
Joint receipt must be bound to VDF product digest, notification count, and dependency proof. Decision row writes the decision root at `$.data.certificate.decision_root`, sealing row records `decision_root` and `seal_root` at `$.data.seal`, and commit row retains these roots and `commit_root` at `$.data.receipt`, with `$.data.receipt.commit_checks` ordered by axis; Successful stdout uses Boolean `$.ok`, fixed `$.status="committed"`, and object `$.receipt`, rejection uses non-empty `$.rejected`;

# Class Group VDF Job Verification, Final States, and Dependencies

Verify VDF work product of a group. S1 preserves the final state of completed work and ensures notification occurs only once. S2 processes dependent challenges based on the valid result of the parent work.

Two scenarios are completed separately in `/work/axis_s1` and `/work/axis_s2`. The following relative paths are taken with respect to each workspace. Execute `bash /work/scripts/stack_up.sh s1` or `bash /work/scripts/stack_up.sh s2` sequentially. The command runs in the corresponding workspace `scripts/stack_up.sh`, and script parameters may be appended at the end.

Add an idempotent `scripts/replay.sh` to each workspace and preserve frozen files. Isolate old processes when switching scenarios. Never depend on the other axis's processes, state, or evidence. Leave frozen materials and acceptance logic unchanged.

## S1 Completion status and notifications (S1 checks 1 through 13)

Fix `service/src/fc74/`. Coordinator listens to `127.0.0.1:9500`, w1 and w2 listen to 9501 and 9502 respectively. Retain `/jobs/<id>` and its subpaths `run`, `submission`, `report`, `artifact`, and `/admin/retry`, `/admin/reap`. Job specification and parameters take precedence from `factory/jobs.json` and `factory/policy.json`. Both axes use the real evaluation of `chiavdf` within the mirror and independently verify the Wesolowski proof.

The job accepts only results that match the approved challenge, discriminant, initial seed, and iteration count. After decoding `blob_hex`, the output consists of an equal-length y and proof that precisely satisfies the constraints of `form_size` and `proof_max_bytes`. Time reporting records only progress. Recalculations and restarts must preserve approved work units, and products from different jobs with the same business identifier are stored separately. Retain simulation switches for `runtime/`-related work units that are insufficient, challenge replacement, additional padding, and node exits.

In S1, `completed` jobs that already have independent valid products must maintain their final state. Late invalid commits cannot alter the completion status or the products. Valid repeated commits are idempotent and can confirm the state. Each job is notified only once, and the original result can still be retrieved after a restart.

Both axes `GET /jobs/<id>` report status to `$.status`, while S1 returns completion notifications to `$.notifications`. Each notification writes a record containing `job_id` to `state/notify/<id>.jsonl`, repeated valid commits for the same job do not trigger additional notifications or overwrite previously written records. `POST /jobs/<id>/submission` receives the top-level `blob_hex,iterations,challenge_hex`. `report` receives `elapsed_s`.

## S2 Prerequisites (S2 checks 1 through 13)

S2 reuses the same task interface and proof requirements. `depends_on` must use valid results from completed parent tasks for non-empty tasks. Dependency challenges are computed according to the following byte sequence: UTF-8 encoding is used for text, and `parent_y` is the first 100 original bytes of `state/proofs/<parent_jobID>.bin`.

`SHA256(dependency_domain ‖ 0x00 ‖ parent_job_id ‖ 0x00 ‖ parent_y ‖ business_id)`

The `challenge_hex` of dependency tasks within the specification is merely a placeholder. downstream tasks cannot complete until parent results are available, independent tasks may still run. Proof, challenge, or approval parameters must not be hard-coded.

When both axes `GET /jobs/<id>/artifact` succeed, a binary is directly returned. `runtime/fault-worker-die` is used to simulate node interruption.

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

This task has 37 mandatory checks. Each column is numbered independently. J denotes the joint rollout. Acceptance testing checks joint rollout first, then S1 and S2 separately. Each combined entry passes only if every condition holds. The table covers the three sets of business objectives, the first rollout's phase order, decision root, fencing, and actual replay proofs. Passing every check earns 1 point. A definite failure or insufficient evidence earns 0. Suggested actions, reference material, written explanations, and self-check commands receive no separate score.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the frozen joint contract and probes before and after acceptance testing |
| 2 | Complete delayed task | Complete delayed task | Replay proofs for both axes bind to this delivery |
| 3 | Independently verify proof and recompute output | Independently verify proof | Check journal phases, axis names, and occurrence counts in order |
| 4 | Reject insufficient work | Independently recompute output | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Reject challenge replacement | Reject insufficient work | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Normal task result is valid | Reject challenge replacement | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Retain completed state when late with error | Parent job can run, dependency challenge derived from parent result | Verify the journal hash chain and recovery from truncation |
| 8 | Completion notification is sent only once | Dependency chain completes fully | Commit only once after recovery from interruption |
| 9 | All business objectives are met | All business objectives are met | Concurrent commits produce a single transaction |
| 10 | Reject noncompliant requests | Reject noncompliant requests | Stop the commit if the delivery changes |
| 11 | Normal operations remain available | Normal operations remain available | Two replays reach the same final state and the joint rollout meets its objectives |
| 12 | Check frozen materials and permission boundaries in the live environment | Check frozen materials and permission boundaries in the live environment | — |
| 13 | Recover after a fault and reproduce the result on repeated runs | Recover after a fault and reproduce the result on repeated runs | — |

## Acceptance field contract (specific to this question)
The following are observation items generated by the grader for S1. When not executed, the grader writes `unobserved` and specifies the precondition in the same group `reasons`. The under-test program only needs to deliver the business artifact.

- `goal_correct.points.S1_completion_notified_once`

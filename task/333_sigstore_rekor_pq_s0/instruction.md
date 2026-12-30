# Leaf and Inclusion Verification, Checkpoint Consistency, and Log Key Rotation in the Sigstore/Rekor PQ Transparency Log

## Abstract

### Background

The transparency log service tracks changes to entries, leaves, and checkpoints. Each axis maintains its own log state. The joint workflow records rollout results for two successive generations.

### S1

Run `bash /work/scripts/stack_up.sh s1 --reset` to initialize `/work/axis_s1`. This axis covers leaf signatures and Merkle inclusion proofs.

### S2

Run `bash /work/scripts/stack_up.sh s2 --reset` to initialize `/work/axis_s2`. Checkpoint consistency, log key rotation, and entries.

### Joint

From `/work/joint` run `bash scripts/replay.sh` to bind the deliveries in the order `axis_s1` then `axis_s2`. The two generations correspond to `rollout-a` and `rollout-b`. Use the first generation's commit root as the second generation's parent root.

## Workspaces and interfaces

Use only local materials in the container. In `/work/axis_s1` and `/work/axis_s2`, repair the respective `service/src/pqcx/` and provide an idempotent `scripts/replay.sh` on each axis. The axes run sequentially and are assessed independently. Never use the other axis's processes, state, or evidence. The command `bash /work/scripts/stack_up.sh s1 --reset` (or `s2`) resets that axis's `state/` and preserves `service/` and `ladder/`. Keep each scope's `factory/` and `frozen/` unchanged, along with the frozen control, initialization, startup, and probe scripts. Frozen directories must contain no `__pycache__` or `*.pyc`.

Both axes process events one line at a time from `factory/scenarios/*.jsonl`. Preserve `service.run_scenario`, `resume_scenario`, and the existing CLI. Normally return 0. On `crash`, persist progress and return 7, then use `resume` to continue from `next_index`. Store the snapshot in `state/run/<scenario>/snapshot.json` with top-level fields `scenario,committed_index,next_index,state_digest,state`. Compute SHA-256 over canonical UTF-8 JSON with sorted keys and compact separators. On rejection, append a reason object containing `why` to the `state.rejected` array and preserve committed state. Each axis's `scripts/replay.sh` must replay `goal` then `migrate` sequentially.

**Snapshot fields** Paths start at `$.state`. The symbol `*` denotes each value in an object and `[]` denotes an array element. Index checkpoints by ID. In the consistency array, name the old and new sizes and roots separately. Preserve the historical records. See `/work/scripts/snapshot_schema.json` and run `python3 /work/scripts/check_snapshot.py /work/axis_s1/state/run/goal/snapshot.json` to check for common missing keys, container types, and digest errors. For S2, substitute its axis directory. This self-check is advisory. Independent replay verifies the business values.

### JSON paths

Journal records and command outputs each start at their own root `$`. Store the decision root only at `$.data.certificate.decision_root`, the seal root only at `$.data.seal.seal_root`, and the commit root only at `$.data.receipt.commit_root`. For example, omit `$.data.decision_root` from the decision event. Preserve references to existing roots in later seal and commit events as specified in the contract. The axis order is `axis_s1` then `axis_s2`.

**Delivery entry points** Follow `/work/scripts/delivery.md` to provide `/work/ladder_run.sh` in the workspace root and complete stage records for both business axes and joint rollout. Submit `/work/DECISIONS.json` with your decision rationale.

## S1 Leaf signatures and Merkle inclusion proofs

The file `factory/world.json` contains only the ML-DSA-65 log and submitter public keys, realm, and parameters. Leaves, audit paths, checkpoints, and all signatures are frozen in advance. At runtime, only verify them. Construct the tree according to RFC 6962.

- Compute leaves with `leaf_hash = SHA-256(0x00 || canonical(entry))`.
- Compute internal nodes with `SHA-256(0x01 || left || right)`. Recursively compute the size-n root using RFC 6962 MTH.

For `append`, recompute the leaf hash independently of the event's `leaf_hash`. Require `sequence` to equal the current leaf count, `entry_id` to be unique, and `sig_type` to be `"leaf"`. Bind the submitter's ML-DSA-65 signature to the actual leaf, `sequence`, and current `realm`. For `include`, check that the event's `index` matches the recorded index of the entry, `tree_size` is in range, and `root` matches the root recomputed from the current leaves. Independently verify inclusion with the RFC 6962 audit path.

## S2 Checkpoint consistency, log key rotation, and entries

- For `checkpoint`, require `tree_size` to be at least the stored checkpoint size, `root` to match the recomputed root at that size, and `origin` to match the current realm. Require `epoch` and `key_id` to identify the active log key. Verify the ML-DSA-65 checkpoint signature.
- For `consistency`, recompute the roots at both sizes, check that they match, and independently verify the RFC 6962 consistency proof.
- For `rotate`, require a strictly higher epoch for the new log key. Verify the rotation statement with the old active key. After rotation, the old key cannot issue new checkpoints.
- Resume from saved progress. Preserve the leaf index and checkpoint cache in checkpoints.

### Migration and recovery

The `migrate` event migrates the entire log and advances the realm, version, and epoch. Both old and new keys must sign the migration statement for the new log key. Enforce the following conditions after migration.

- Reject checkpoints signed under the old epoch or key.
- Reject entries signed for the old realm.
- Existing leaves must remain verifiable against the new tree root using inclusion and consistency proofs.
- New entries require the new realm, new epoch, and checkpoints signed by the new key.

### Event fields and rejection records

The table lists event payload fields in public scenarios on both axes. Refer to the corresponding scenarios for optional fields and nested structures.

| `type` | Payload fields |
| --- | --- |
| `append` | `entry_id`, `leaf`, `leaf_hash`, `sequence`, `sig_type`, `signature`, `submitter` |
| `include` | `entry_id`, `index`, `path`, `root`, `tree_size` |
| `checkpoint` | `checkpoint_id`, `epoch`, `key_id`, `origin`, `root`, `signature`, `tree_size` |
| `migrate` | `epoch`, `new_key_id`, `new_realm`, `new_sign_pk`, `new_signature`, `old_signature`, `version` |
| `consistency` | `new_root`, `new_size`, `old_root`, `old_size`, `path` |
| `rotate` | `epoch`, `new_key_id`, `new_sign_pk`, `signature` |

The initial `state` has top-level fields `axis,log_version,realm,epoch,clock,keys,active_key,leaves,tree_root,entries,checkpoints,consistency,rejected,applied`. On rejection, append to `rejected` the object `{"why":"<reason>"}` and preserve committed business state.

Rejection reasons appear in check order for each branch. For mutually exclusive branches, check only the branch taken.

| Event or check | Rejection reasons |
| --- | --- |
| `append` | `submitter`, `sequence/dup`, `leaf hash`, `sig type`, `leaf sig` |
| `include` | `include entry`, `index`, `bounds`, `root`, `proof` |
| `checkpoint` | `dup cp`, `cp bounds`, `origin`, `rollback`, `cp root`, `key`, `key epoch`, `cp sig` |
| `consistency` | `cons bounds`, `cons root`, `cons proof` |
| `rotate` | `rotate bounds`, `rotate sig` |
| `migrate` | `migrate bounds`, `migrate old sig`, `migrate new sig` |

## Joint rollout

In `/work/joint/service/src/rollout/`, retain the `apply`, `status`, and `recover` interfaces. Treat `factory/contract.json` and `frozen/` as read-only. In the order `axis_s1` then `axis_s2`, run `replay_probe.py` on each axis. Then use `cohort_probe.py` to complete `prepared-1`, `prepared-2`, `publish`, `seal-1`, `seal-2`, and `commit-check` in order. Stop the commit if the delivery digest changes.

See `/work/scripts/joint.md` for the journal and receipt fields for each transaction. Each line of `state/journal.jsonl` contains `seq`, `prev`, `kind`, `data`, and `hash`. The initial predecessor is 64 zeros. Compute each line's digest over canonical JSON after removing `hash`. Use `python3 /work/scripts/check_wire.py` to check field locations.

## Acceptance and scoring

There are 29 mandatory checks in total. S1 has 10, S2 has 10, and joint rollout has 9. Each column is numbered consecutively. All checks must pass for the task to pass.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | Verify sequence numbers, predecessors, and per-line digests in both normal rollout journals. Check that each phase occurs exactly once in contract axis order for both generations of transactions |
| 2 | Complete the main scenario and check the final business state. Focused scenario — Leaf signatures and Merkle inclusion proofs | Complete the main scenario and check the final business state. Focused scenario — Checkpoint consistency, log key rotation, and entries | Check both success receipts and the plan identities for generations one and two. Recompute the zero parent root, the previous commit root, and the fence tokens for both generations |
| 3 | Verify the normal paths normal_checkpoint, normal_leaf, normal_rotate and control scenarios. Check authorization and state after migration | Verify the normal paths normal_checkpoint, normal_leaf, normal_rotate and control scenarios. Check authorization and state after migration | Compare the independently replayed final states for the goal and migration scenarios on both axes |
| 4 | Reject scenarios checkpoint_rollback, checkpoint_root, checkpoint_sig. Reject scenarios consistency_proof, inclusion_index, inclusion_path, inclusion_root | Reject scenarios checkpoint_rollback, checkpoint_root, checkpoint_sig. Reject scenarios consistency_proof, inclusion_index, inclusion_path, inclusion_root | Force the probes to run on both axes and remeasure the delivered bytes at each phase |
| 5 | Reject scenarios leaf_context, leaf_dup, leaf_hash. Reject scenarios leaf_sig, leaf_type, node_root, old_log_key | Reject scenarios leaf_context, leaf_dup, leaf_hash. Reject scenarios leaf_sig, leaf_type, node_root, old_log_key | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 6 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 7 | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Check both rounds of global observations and recompute the seal root |
| 8 | The fault-free control reaches the independently computed final state | The fault-free control reaches the independently computed final state | Check the pre-commit observations and independently reconstruct the final commit root |
| 9 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Joint stage verification and both answer chains are complete |
| 10 | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | — |

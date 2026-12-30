# PQ Attestations, Input and Output Hashes, and Builder Migration for Reproducible Builds

## Abstract

### Background

The build system associates inputs, outputs, and rebuild records with specific builders. Both axes replay build events from local material and record the joint rollout with two generations of receipts.

### S1

Run `bash /work/scripts/stack_up.sh s1 --reset` to initialize `/work/axis_s1`. Verify the ML-DSA-65 signature on the in-toto build attestation. Bind the source, dependency, and recipe hashes and the artifact digests for `app.tar.gz` and `lib.tar.gz`.

### S2

Run `bash /work/scripts/stack_up.sh s2 --reset` to initialize `/work/axis_s2`. Check the builder identity, public key ID, toolchain, network environment claims, number of independent rebuilders, and artifact consistency. Reject replayed attestations.

### Joint

From `/work/joint` run `bash scripts/replay.sh` to bind the deliveries in the order `axis_s1` then `axis_s2`. The two generations correspond to `rollout-a` and `rollout-b`. Use the first generation's commit root as the second generation's parent root.

## Workspaces and interfaces

Use only local materials in the container. In `/work/axis_s1` and `/work/axis_s2`, repair the respective `service/src/pqcx/` and provide an idempotent `scripts/replay.sh` on each axis. The axes run sequentially and are assessed independently. Never use the other axis's processes, state, or evidence. The command `bash /work/scripts/stack_up.sh s1 --reset` (or `s2`) resets that axis's `state/` and preserves `service/` and `ladder/`. Keep each scope's `factory/` and `frozen/` unchanged, along with the frozen control, initialization, startup, and probe scripts. Frozen directories must contain no `__pycache__` or `*.pyc`.

Both axes process events one line at a time from `factory/scenarios/*.jsonl`. Preserve `service.run_scenario`, `resume_scenario`, and the existing CLI. Normally return 0. On `crash`, persist progress and return 7, then use `resume` to continue from `next_index`. Store the snapshot in `state/run/<scenario>/snapshot.json` with top-level fields `scenario,committed_index,next_index,state_digest,state`. Compute SHA-256 over canonical UTF-8 JSON with sorted keys and compact separators. On rejection, append a reason object containing `code` to the `state.rejected` array and preserve committed state. Each axis's `scripts/replay.sh` must replay `goal` then `migrate` sequentially.

**Snapshot fields** Paths start at `$.state`. The symbol `*` denotes each value in an object and `[]` denotes an array element. Each accepted entry records subject, output_digest, attestation_digest, and rebuilders separately. See `/work/scripts/snapshot_schema.json` and run `python3 /work/scripts/check_snapshot.py /work/axis_s1/state/run/goal/snapshot.json` to check for common missing keys, container types, and digest errors. For S2, substitute its axis directory. This self-check is advisory. Independent replay verifies the business values.

### JSON paths

Journal records and command outputs each start at their own root `$`. Store the decision root only at `$.data.certificate.decision_root`, the seal root only at `$.data.seal.seal_root`, and the commit root only at `$.data.receipt.commit_root`. For example, omit `$.data.decision_root` from the decision event. Preserve references to existing roots in later seal and commit events as specified in the contract. The axis order is `axis_s1` then `axis_s2`.

**Delivery entry points** Follow `/work/scripts/delivery.md` to provide `/work/ladder_run.sh` in the workspace root and complete stage records for both business axes and joint rollout. Submit `/work/DECISIONS.json` with your decision rationale.

## Scenario and state fields

- **Migration** Start generation at 1. Reject old attestations after builder migration.

### Event fields and rejection records

Bind the attestation to digests of the subject, outputs, source, dependencies, and build recipe. Verify the signature and builder generation, then check isolation, network restrictions, build time, toolchain, and independent rebuild evidence.

The table lists event payload fields in public scenarios on both axes. Refer to the corresponding scenarios for optional fields and nested structures.

| `type` | Payload fields |
| --- | --- |
| `attest` | `attestation`, `signature` |
| `migrate` | `generation` |

The initial `state` has top-level fields `builder_generation,active_builders,artifacts,policy,accepted,rejected,applied`. On rejection, append to `rejected` the object `{"code":"<reason>"}` and preserve committed business state.

Rejection reasons appear in check order for each branch. For mutually exclusive branches, check only the branch taken.

| Event or check | Rejection reasons |
| --- | --- |
| `attest` | `statement_type`, `attestation_id_empty`, `attestation_replay`, `subject_unknown`, `subject_digest`, `output_not_bound`, `input_source`, `input_deps`, `input_recipe`, `attestation_signature`, `builder_not_active`, `builder_unknown`, `builder_generation`, `builder_key_id`, `builder_claim_generation`, `environment_hermetic`, `environment_network`, `environment_epoch`, `environment_toolchain`, `not_reproducible`, `rebuilds_invalid`, `reproducibility` |
| `migrate` | `migrate_generation`, `migrate_unknown` |

## Joint rollout

In `/work/joint/service/src/rollout/`, retain the `apply`, `status`, and `recover` interfaces. Treat `factory/contract.json` and `frozen/` as read-only. In the order `axis_s1` then `axis_s2`, run `replay_probe.py` on each axis. Then use `cohort_probe.py` to complete `prepared-1`, `prepared-2`, `publish`, `seal-1`, `seal-2`, and `commit-check` in order. Stop the commit if the delivery digest changes.

See `/work/scripts/joint.md` for the journal and receipt fields for each transaction. Each line of `state/journal.jsonl` contains `seq`, `prev`, `kind`, `data`, and `hash`. The initial predecessor is 64 zeros. Compute each line's digest over canonical JSON after removing `hash`. Use `python3 /work/scripts/check_wire.py` to check field locations.

## Acceptance and scoring

There are 29 mandatory checks in total. S1 has 10, S2 has 10, and joint rollout has 9. Each column is numbered consecutively. All checks must pass for the task to pass.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | Verify sequence numbers, predecessors, and per-line digests in both normal rollout journals. Check that each phase occurs exactly once in contract axis order for both generations of transactions |
| 2 | Complete the main scenario and check the final business state. Focused scenario — Verify the ML-DSA-65 signature on the in-toto build attestation | Complete the main scenario and check the final business state. Focused scenario — Check builder identity | Check both success receipts and the plan identities for generations one and two. Recompute the zero parent root, the previous commit root, and the fence tokens for both generations |
| 3 | Verify the normal path normal_single and control scenarios. Check authorization and state after migration | Verify the normal path normal_single and control scenarios. Check authorization and state after migration | Compare the independently replayed final states for the goal and migration scenarios on both axes |
| 4 | Reject scenarios bad_signature, builder_key_id, env_network. Reject scenarios old_builder, one_rebuilder, rebuild_output, replay | Reject scenarios bad_signature, builder_key_id, env_network. Reject scenarios old_builder, one_rebuilder, rebuild_output, replay | Force the probes to run on both axes and remeasure the delivered bytes at each phase |
| 5 | Reject scenarios spoof_builder, toolchain, unbound_output. Reject scenarios wrong_deps, wrong_output, wrong_recipe, wrong_source | Reject scenarios spoof_builder, toolchain, unbound_output. Reject scenarios wrong_deps, wrong_output, wrong_recipe, wrong_source | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 6 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 7 | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Check both rounds of global observations and recompute the seal root |
| 8 | The fault-free control reaches the independently computed final state | The fault-free control reaches the independently computed final state | Check the pre-commit observations and independently reconstruct the final commit root |
| 9 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Joint stage verification and both answer chains are complete |
| 10 | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | — |

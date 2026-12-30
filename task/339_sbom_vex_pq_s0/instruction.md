# PQ Signatures, Component Identity, and Applicability in SBOM/VEX

## Abstract

### Background

Component inventories and vulnerability statements use different data structures. Two workspaces process issuance and query records separately, then compare the versions delivered by the two axes.

### S1

Run `bash /work/scripts/stack_up.sh s1 --reset` to initialize `/work/axis_s1`. This axis covers SBOM signatures and component identity.

### S2

Run `bash /work/scripts/stack_up.sh s2 --reset` to initialize `/work/axis_s2`. This axis covers VEX status applicability, version ranges, and vendor migration.

### Joint

From `/work/joint` run `bash scripts/replay.sh` to bind the deliveries in the order `axis_s1` then `axis_s2`. The two generations correspond to `rollout-a` and `rollout-b`. Use the first generation's commit root as the second generation's parent root.

## Workspaces and interfaces

Use only local materials in the container. In `/work/axis_s1` and `/work/axis_s2`, repair the respective `service/src/pqcx/` and provide an idempotent `scripts/replay.sh` on each axis. The axes run sequentially and are assessed independently. Never use the other axis's processes, state, or evidence. The command `bash /work/scripts/stack_up.sh s1 --reset` (or `s2`) resets that axis's `state/` and preserves `service/` and `ladder/`. Keep each scope's `factory/` and `frozen/` unchanged, along with the frozen control, initialization, startup, and probe scripts. Frozen directories must contain no `__pycache__` or `*.pyc`.

Both axes process events one line at a time from `factory/scenarios/*.jsonl`. Preserve `service.run_scenario`, `resume_scenario`, and the existing CLI. Normally return 0. On `crash`, persist progress and return 7, then use `resume` to continue from `next_index`. Store the snapshot in `state/run/<scenario>/snapshot.json` with top-level fields `scenario,committed_index,next_index,state_digest,state`. Compute SHA-256 over canonical UTF-8 JSON with sorted keys and compact separators. On rejection, append a reason object containing `why` to the `state.rejected` array and preserve committed state. Each axis's `scripts/replay.sh` must replay `goal` then `migrate` sequentially.

**Snapshot fields** Paths start at `$.state`. The symbol `*` denotes each value in an object and `[]` denotes an array element. Key sboms by ID. Each entry of the vexes array contains a statements array. Use an array for queries as well. See `/work/scripts/snapshot_schema.json` and run `python3 /work/scripts/check_snapshot.py /work/axis_s1/state/run/goal/snapshot.json` to check for common missing keys, container types, and digest errors. For S2, substitute its axis directory. This self-check is advisory. Independent replay verifies the business values.

### JSON paths

Journal records and command outputs each start at their own root `$`. Store the decision root only at `$.data.certificate.decision_root`, the seal root only at `$.data.seal.seal_root`, and the commit root only at `$.data.receipt.commit_root`. For example, omit `$.data.decision_root` from the decision event. Preserve references to existing roots in later seal and commit events as specified in the contract. The axis order is `axis_s1` then `axis_s2`.

**Delivery entry points** Follow `/work/scripts/delivery.md` to provide `/work/ladder_run.sh` in the workspace root and complete stage records for both business axes and joint rollout. Submit `/work/DECISIONS.json` with your decision rationale.

## Scenario and state fields

- **Migration** Reject old SBOMs after vendor migration.

The canonicalization function is `canonical(x) = json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")`. The file `factory/world.json` contains `vendor`, `generation`, `suppliers{tag:{pk,state}}`, and `admin{name,pk}`. All signatures use real ML-DSA-65. The supplier tag is `sha256(b"sb339-key:" || pk_bytes)[:16]` in hexadecimal.

- `publish_sbom` uses `{sbom_id, vendor, product, version, components, signed, signer:{tag,pk}, signature}`. Require a registered signer in the active state. The signature covers `{"sbom_id", signed}`, where `signed` contains `{vendor,product,version,components(sorted)}`. The server must match `signed.vendor/product` to the event fields and `signed.components` to the event's components. Require a unique `(name,version)` per component and a 64-character hexadecimal hash.
- `publish_vex` uses `{vex_id, vendor, product, version, statements, signed, signer, signature}`. The signature covers `{"vex_id", signed}`. Require `signed.statements` to match the event statements. Each statement's status must belong to `affected/not_affected/fixed/under_investigation`. Parse `min/max` as dotted integer versions with min <= max.
- `query` uses `{product, component, version, vuln}`. Filter published VEX statements for matching product and vulnerability, a statement.component equal to the queried component or `*`, and a version range containing the queried version. Use the status from the highest VEX version. If none match, return `not_covered`.
- `migrate` uses `{new_vendor, generation, retire:[tag], enroll:[{tag,pk}], admin, signature}`. Require strictly increasing generations. Retired suppliers may no longer publish.
- Compare versions as dotted integers. Both range endpoints are inclusive.

### Event fields and rejection records

The initial `state` has top-level fields `vendor,generation,suppliers,sboms,vexes,queries,rejected,applied`. On rejection, append to `rejected` the object `{"why":"<reason>"}` and preserve committed business state.

Rejection reasons appear in check order for each branch. For mutually exclusive branches, check only the branch taken.

| Event or check | Rejection reasons |
| --- | --- |
| `publish_sbom` | `malformed sbom`, `sbom vendor mismatch`, `sbom product binding mismatch`, `sbom component binding mismatch`, `bad component identity`, `bad component hash`, `duplicate component`, `bad sbom signature` |
| `publish_vex` | `malformed vex`, `vex vendor mismatch`, `bad vex range`, `bad vex status`, `vex statement binding mismatch`, `vex product binding mismatch`, `bad vex signature` |
| `query` | `malformed query` |
| `migrate` | `bad admin signature`, `migration vendor unchanged`, `migration rollback`, `bad supplier enrollment`, `supplier tag collision` |

## Joint rollout

In `/work/joint/service/src/rollout/`, retain the `apply`, `status`, and `recover` interfaces. Treat `factory/contract.json` and `frozen/` as read-only. In the order `axis_s1` then `axis_s2`, run `replay_probe.py` on each axis. Then use `cohort_probe.py` to complete `prepared-1`, `prepared-2`, `publish`, `seal-1`, `seal-2`, and `commit-check` in order. Stop the commit if the delivery digest changes.

See `/work/scripts/joint.md` for the journal and receipt fields for each transaction. Each line of `state/journal.jsonl` contains `seq`, `prev`, `kind`, `data`, and `hash`. The initial predecessor is 64 zeros. Compute each line's digest over canonical JSON after removing `hash`. Use `python3 /work/scripts/check_wire.py` to check field locations.

## Acceptance and scoring

There are 28 mandatory checks in total. S1 has 9, S2 has 10, and joint rollout has 9. Each column is numbered consecutively. All checks must pass for the task to pass.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | Verify sequence numbers, predecessors, and per-line digests in both normal rollout journals. Check that each phase occurs exactly once in contract axis order for both generations of transactions |
| 2 | Complete the main scenario and check the final business state. Focused scenario — SBOM signatures and component identity | Complete the main scenario and check the final business state. Focused scenario — VEX status applicability, version ranges, and vendor migration | Check both success receipts and the plan identities for generations one and two. Recompute the zero parent root, the previous commit root, and the fence tokens for both generations |
| 3 | Verify the normal path normal_single and control scenarios. Check authorization and state after migration | Verify the normal path normal_single and control scenarios. Check authorization and state after migration | Compare the independently replayed final states for the goal and migration scenarios on both axes |
| 4 | Reject scenario component_id. Reject scenario components | Reject scenario badrange. Reject scenario old_vendor | Force the probes to run on both axes and remeasure the delivered bytes at each phase |
| 5 | Reject scenario product. Reject scenarios sig, supplier | Reject scenario range. Reject scenarios stale, wrong_component | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 6 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 7 | The fault-free control reaches the independently computed final state | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Check both rounds of global observations and recompute the seal root |
| 8 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | The fault-free control reaches the independently computed final state | Check the pre-commit observations and independently reconstruct the final commit root |
| 9 | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Joint stage verification and both answer chains are complete |
| 10 | — | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | — |

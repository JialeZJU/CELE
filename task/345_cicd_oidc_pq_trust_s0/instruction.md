# Token Signatures, Workflow, Repository and Environment Trust, and IdP Migration in CI/CD OIDC PQ Trust

## Abstract

### Background

The continuous integration service associates token exchanges with repositories, workflows, and deployment environments. Each axis loads its own trust configuration and retains separate runtime records.

### S1

Run `bash /work/scripts/stack_up.sh s1 --reset` to initialize `/work/axis_s1`. This axis covers token signatures and claim binding.

### S2

Run `bash /work/scripts/stack_up.sh s2 --reset` to initialize `/work/axis_s2`. This axis covers workflow, repository, and environment trust, replay, and IdP migration.

### Joint

From `/work/joint` run `bash scripts/replay.sh` to bind the deliveries in the order `axis_s1` then `axis_s2`. The two generations correspond to `rollout-a` and `rollout-b`. Use the first generation's commit root as the second generation's parent root.

## Workspaces and interfaces

Use only local materials in the container. In `/work/axis_s1` and `/work/axis_s2`, repair the respective `service/src/pqcx/` and provide an idempotent `scripts/replay.sh` on each axis. The axes run sequentially and are assessed independently. Never use the other axis's processes, state, or evidence. The command `bash /work/scripts/stack_up.sh s1 --reset` (or `s2`) resets that axis's `state/` and preserves `service/` and `ladder/`. Keep each scope's `factory/` and `frozen/` unchanged, along with the frozen control, initialization, startup, and probe scripts. Frozen directories must contain no `__pycache__` or `*.pyc`.

Both axes process events one line at a time from `factory/scenarios/*.jsonl`. Preserve `service.run_scenario`, `resume_scenario`, and the existing CLI. Normally return 0. On `crash`, persist progress and return 7, then use `resume` to continue from `next_index`. Store the snapshot in `state/run/<scenario>/snapshot.json` with top-level fields `scenario,committed_index,next_index,state_digest,state`. Compute SHA-256 over canonical UTF-8 JSON with sorted keys and compact separators. On rejection, append a reason object containing `why` to the `state.rejected` array and preserve committed state. Each axis's `scripts/replay.sh` must replay `goal` then `migrate` sequentially.

**Snapshot fields** Paths start at `$.state`. The symbol `*` denotes each value in an object and `[]` denotes an array element. The trusted object contains repos, workflows, and environments. Use an array for used_tokens and a separate object for exchanges. See `/work/scripts/snapshot_schema.json` and run `python3 /work/scripts/check_snapshot.py /work/axis_s1/state/run/goal/snapshot.json` to check for common missing keys, container types, and digest errors. For S2, substitute its axis directory. This self-check is advisory. Independent replay verifies the business values.

### JSON paths

Journal records and command outputs each start at their own root `$`. Store the decision root only at `$.data.certificate.decision_root`, the seal root only at `$.data.seal.seal_root`, and the commit root only at `$.data.receipt.commit_root`. For example, omit `$.data.decision_root` from the decision event. Preserve references to existing roots in later seal and commit events as specified in the contract. The axis order is `axis_s1` then `axis_s2`.

**Delivery entry points** Follow `/work/scripts/delivery.md` to provide `/work/ladder_run.sh` in the workspace root and complete stage records for both business axes and joint rollout. Submit `/work/DECISIONS.json` with your decision rationale.

## S1 Token signatures and claim binding

The file `factory/world.json` contains only the IdP public key, issuer, audience, epoch, trusted repo/workflow/environment, and parameters. All tokens, trust rules, and migration statements have frozen ML-DSA-65 signatures for runtime verification only.

- The IdP public key in `exchange` must equal the current IdP public key. Verify the token signature with that key.
- Bind the token signature to `issuer`, `audience`, the entire `subject{repo,workflow,ref, environment}`, `token_id`, `issued_at`, `expires`, `nonce`, and `epoch`. Reject any field substitution.
- Compute the exchange record's context digest over the full signed token, including audience and subject.
- Require `exchange_nonce` to match the nonce in the token.

## S2 Workflow, repository, and environment trust, replay, and IdP migration

- Require `issuer` and `epoch` to match the current IdP state. The token must be within `[issued_at, expires]`.
- The token's `subject.repo` must belong to the trusted repository set, `subject.workflow` to the trusted workflow set, and `requested_role` to the set of trusted roles for `subject.environment`.
- Use a replay cache to allow a single exchange per `token_id`.
- Require the current IdP key to sign `register_trust` / `revoke_trust` and bind the issuer, epoch, and rules.
- Resume from saved progress. Preserve the single-use token cache and exchange ledger in checkpoints.

### Migration and recovery

The `migrate_idp` event migrates the IdP issuer, signing key, and epoch together. Both old and new keys sign it. After migration, reject tokens with an old issuer or epoch, including tokens signed by the old key and tokens signed by the new key with old claims. Exchanges must succeed for tokens with the new issuer and epoch.

### Event fields and rejection records

The table lists event payload fields in public scenarios on both axes. Refer to the corresponding scenarios for optional fields and nested structures.

| `type` | Payload fields |
| --- | --- |
| `exchange` | `exchange_id`, `exchange_nonce`, `idp_pk`, `requested_role`, `token` |
| `migrate_idp` | `epoch`, `new_issuer`, `new_pk`, `new_signature`, `old_signature` |
| `advance` | `seconds` |
| `register_trust` | `epoch`, `idp_pk`, `rule`, `signature` |

The initial `state` has top-level fields `axis,issuer,idp_pk,audience,epoch,clock,trusted,used_tokens,exchanges,rejected,applied`. On rejection, append to `rejected` the object `{"why":"<reason>"}` and preserve committed business state.

Rejection reasons appear in check order for each branch. For mutually exclusive branches, check only the branch taken.

| Event or check | Rejection reasons |
| --- | --- |
| `register_trust`, `revoke_trust` | `trust epoch`, `trust key`, `trust sig`, `trust rule` |
| `exchange` | `exchange key`, `token sig`, `audience`, `issuer/epoch`, `expiry`, `repo`, `workflow`, `environment`, `nonce`, `replay` |
| `migrate_idp` | `migrate epoch`, `migrate old sig`, `migrate new sig` |

## Joint rollout

In `/work/joint/service/src/rollout/`, retain the `apply`, `status`, and `recover` interfaces. Treat `factory/contract.json` and `frozen/` as read-only. In the order `axis_s1` then `axis_s2`, run `replay_probe.py` on each axis. Then use `cohort_probe.py` to complete `prepared-1`, `prepared-2`, `publish`, `seal-1`, `seal-2`, and `commit-check` in order. Stop the commit if the delivery digest changes.

See `/work/scripts/joint.md` for the journal and receipt fields for each transaction. Each line of `state/journal.jsonl` contains `seq`, `prev`, `kind`, `data`, and `hash`. The initial predecessor is 64 zeros. Compute each line's digest over canonical JSON after removing `hash`. Use `python3 /work/scripts/check_wire.py` to check field locations.

## Acceptance and scoring

There are 29 mandatory checks in total. S1 has 10, S2 has 10, and joint rollout has 9. Each column is numbered consecutively. All checks must pass for the task to pass.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | Verify sequence numbers, predecessors, and per-line digests in both normal rollout journals. Check that each phase occurs exactly once in contract axis order for both generations of transactions |
| 2 | Complete the main scenario and check the final business state. Focused scenario — Token signatures and claim binding | Complete the main scenario and check the final business state. Focused scenario — Workflow, repository, and environment trust, replay, and IdP migration | Check both success receipts and the plan identities for generations one and two. Recompute the zero parent root, the previous commit root, and the fence tokens for both generations |
| 3 | Verify the normal paths normal_exchange, normal_trust and control scenarios. Check authorization and state after migration | Verify the normal paths normal_exchange, normal_trust and control scenarios. Check authorization and state after migration | Compare the independently replayed final states for the goal and migration scenarios on both axes |
| 4 | Reject scenarios audience, environment. Reject scenarios expired, idp_key, idp_migrated | Reject scenarios audience, environment. Reject scenarios expired, idp_key, idp_migrated | Force the probes to run on both axes and remeasure the delivered bytes at each phase |
| 5 | Reject scenarios nonce, replay. Reject scenarios repo, subject, workflow | Reject scenarios nonce, replay. Reject scenarios repo, subject, workflow | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 6 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 7 | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Check both rounds of global observations and recompute the seal root |
| 8 | The fault-free control reaches the independently computed final state | The fault-free control reaches the independently computed final state | Check the pre-commit observations and independently reconstruct the final commit root |
| 9 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Joint stage verification and both answer chains are complete |
| 10 | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | Check this axis's stage answers and evidence. Decision, ablation, and fault records are verifiable | — |

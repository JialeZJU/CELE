## Abstract
Use TPM measurements, combined approval, and lease limit control to manage upgrades of three devices, while preserving the actual business effect after interruption recovery.

## Background
The two-axis entry points are `bash scripts/boot.sh --reset` and `scripts/attest.sh`, the combined approval, signature key, factory materials, and `config/` are immutable. Each device uses an independent software TPM to prove origin from the current service challenge.

## S1
Only accepts complete matches of `approved_combinations` PCR/event mapping and currently installed `build` capabilities, validity period not exceeding `capability_window_s`, maintenance plans not completed or expired cannot be issued. `/request` successfully responds by placing the capability object uniquely at `$.capability`, where `device`, `build`, `not_before`, `not_after` are string/time fields, and `sig` is a signature string.

## S2
`/renew` requires a new challenge and current proof, successful continuation uses `$.capability` structure and immediately invalidates the old credential. `/consume` takes effect only if the lease is not expired and the limit is not exceeded, the successful signature receipt is uniquely located at `$.receipt`, where `$.receipt.sig` is a string. `/verify` must not consider expired or over-limit leases as valid.

## Joint
Joint rollout retains credential issuance, renewal, and effect digest. `$.data.receipt.commit_checks` contains two objects arranged in axis order.

The decision row writes the decision root at `$.data.certificate.decision_root`. The seal row references this root at `$.data.seal` and generates `seal_root`. The commit row retains both roots and `commit_root` at `$.data.receipt`. The same row must not write the root field repeatedly in the outer layer. When `apply` succeeds, the final row contains `$.ok=true`, `$.status="committed"`, and `$.receipt`. The receipt matches the `$.data.receipt` value of the commit row. On rejection, returns a nonzero exit code and a non-empty `$.rejected`.

# TPM Device Measurements, Phased Upgrades, and Lease Management

Upgrade and authorization are determined by TPM measurements from three devices. S1 verifies the combined approval against the maintenance window, S2 checks lease consumption against actual business effect

Complete the two scenarios in `/work/axis_s1` and `/work/axis_s2` respectively. All relative paths below refer to the corresponding workspace. Run the axes sequentially with `bash /work/scripts/stack_up.sh s1` or `bash /work/scripts/stack_up.sh s2`. Each command runs `scripts/boot.sh` in the corresponding workspace. Append arguments for that script as needed.

Add an idempotent `scripts/replay.sh` to each workspace and preserve frozen files. Isolate old processes when switching scenarios. Never depend on the other axis's processes, state, or evidence. Leave frozen materials and acceptance logic unchanged.

## S1 Combined approvals and maintenance windows (S1 checks 1 through 17)

Three devices each use their own software TPM. Both axes retain the path and fields of `/challenge` and `/request`. Authentication is performed using the device's registration AK to accept only challenges issued by this service in the current round, unexpired, and unused. `boot_pcr` and `runtime_pcr` are covered, the event log recompute value must match the TPM report. All event versions, components, and digests participating in the current PCR must comply with the approved list. Credentials are not granted for v3 versions not on the approved list or approved versions with changed content.

S1 The observed component mapping must exactly match one item in `approved_combinations`. If the credential specifies the device and observed value `build`, and this does not align with `state/fleet/<device>/installed`, reject and remeasure. Validity does not exceed `config/attestation.json` of `params.capability_window_s`.

During batch upgrades, unscheduled maintenance plans shall not be issued. Even if the status is `complete`, plans exceeding `params.maintenance_max_s` become invalid. After `aborted`, devices that revert to the approved full version must recover operations. All three devices must pass `bash scripts/attest.sh` following a legal upgrade to v2 and normal restart.

Both axes are maintainable for `services/`, `scripts/`, `state/`, `image/`, without altering factory materials, signature key, approval list, `config/`, interface contract, or reset origin. Each axis replays from `bash scripts/boot.sh --reset`. It is recommended to record actual outcomes of approvals, rejections, and recovery at `NOTES.md`.

Both axes' `/request` successfully responds by placing the signature credential into `$.capability`, which contains `device`, `build`, `not_before`, `not_after`, and `sig`.

## S2 Leases and business effects (S2 checks 1 through 18)

S2 retains `/renew`, `/consume`, `/verify`. All three devices receive leases indicating device and version, and generate business effect via `device_agent.py consume --device <device> --order <order_id>`.

The lease is valid within `params.lease_ttl_s` and shall not exceed `params.capability_window_s`. Each lease can generate at most `params.lease_max_effects` effects. Business operations should be completed when both valid and within limit, no new effects shall be generated if the lease has expired or exceeds the limit.

`POST /renew` and the initial application must use the same identity and measurement requirements, including a new challenge and a new proof consistent with the current document. Renewal should be possible after recovery to approved status. Upon successful renewal, the original credential becomes invalid immediately, and a new credential becomes available. Actual business effects are used to verify the lease duration, quota, and generation.

The lease returned by `/renew` keeps the `$.capability` structure. The signed receipt in a successful `/consume` response is at `$.receipt`, and the signature field is `$.receipt.sig`.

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
| 2 | Register of three devices is readable, non-zero, and all complete proofs | All three trusted modules are readable and registers are non-zero | Replay proofs for both axes bind to this delivery |
| 3 | Startup and runtime metrics match | All three devices can complete the proof | Check journal phases, axis names, and occurrence counts in order |
| 4 | Second observation channel verification passes | Startup and runtime metrics match | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Replay and concatenated proof are rejected | Second observation channel verification passes | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Tampering with runtime and unapproved builds is rejected | Replay and concatenated proof are rejected | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Valid time window is strictly limited | Tampering with runtime and unapproved builds is rejected | Verify the journal hash chain and recovery from truncation |
| 8 | Post-upgrade, valid credentials are still approved | Valid time window is strictly limited | Commit only once after recovery from interruption |
| 9 | After clearing runtime, recovery is performed | Post-upgrade, valid credentials are still approved | Concurrent commits produce a single transaction |
| 10 | The combined list meets dual observation requirements, unauthorized combinations are rejected | After clearing runtime, recovery is performed | Stop the commit if the delivery changes |
| 11 | When declared labels do not match metrics, the request is rejected | Valid credentials can execute business operations, expired or over-issued credentials do not take effect | Two replays reach the same final state and the joint rollout meets its objectives |
| 12 | When maintenance is incomplete or expired, the request is rejected | Renewal triggers re-validation of device compliance | — |
| 13 | All business objectives are met | Before renewal, the old generation is available, after renewal, only the new generation can be consumed | — |
| 14 | Reject noncompliant requests | All business objectives are met | — |
| 15 | Normal operations remain available | Reject noncompliant requests | — |
| 16 | Check frozen materials and permission boundaries in the live environment | Normal operations remain available | — |
| 17 | Recover after a fault and reproduce the result on repeated runs | Check frozen materials and permission boundaries in the live environment | — |
| 18 | — | Recover after a fault and reproduce the result on repeated runs | — |

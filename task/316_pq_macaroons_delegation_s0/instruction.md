# Caveat Attenuation and Root Key Rotation in PQ Macaroon/Biscuit Delegation

## Abstract

### Background

Authorization may pass through several levels of delegation. Each use refers to a particular token, context, and active authorization root.

### S1

Work in `/work/axis_s1`. Handle token issuance and successive delegation.

### S2

Work in `/work/axis_s2`. Check use requests and the context in which a token applies.

### Joint

Use `/work/joint/scripts/replay.sh` to check delivery in the order `axis_s1` then `axis_s2` and complete two successive rollout generations. Use the normal commit receipts for the joint roots report.

### Unique JSON paths

Paths begin at the root `$` of each JSON object. The journal transaction ID is `$.data.txid`. In the decision record, store the decision root only at `$.data.certificate.decision_root`. Under `$.data.seal` in the seal record, reference the decision root and store `seal_root`. Under `$.data.receipt` in the commit record, store `decision_root`, `seal_root`, and `commit_root`. Keep all three roots out of the immediate fields of `$.data`. Successful `apply` output uses `$.receipt`. In the output of `status`, each transaction in `$.transactions` has a corresponding `receipt`.

See `/work/scripts/joint.md` for joint rollout fields and input formats.

### Deliverables and frozen files

- S1 checks 2–9 and S2 checks 2–7 read `$.state` from `state/run/<scenario>/snapshot.json` on their respective axes. Each tokens[token_id] entry records subject, issuer, chain_len, grants, context, expires_at, and revoked.
- S1 check 11, S2 check 9, and J8 share the root entry point `/work/ladder_run.sh`. Run it with Bash from `/work`. Each business axis has 16 stages and joint has 10. Write results to each scope's `ladder/progress.json`. See `/work/scripts/delivery.md` for entry point and progress file formats.
- S2 check 10 examines `/work/DECISIONS.json` and 21 reports. Provide `/work/report_*.sh` in the root and write to `/work/report/`. Each per-axis report includes measurements from both S1 and S2.
- Under `axis_s1`, `axis_s2`, and `joint`, keep `factory/` and `frozen/` unchanged. Both business axes also freeze `scripts/fcctl.py`, `scripts/ready_probe.py`, `scripts/seed.py`, and `scripts/stack_up.sh`. Changing frozen files blocks the corresponding measurements. Implement business logic in each axis's `service/src/` and use its `scripts/replay.sh` for replay.

## Shared interfaces and business rules for both axes

The axes run sequentially in isolation. Each uses only its own `factory/`, `frozen/`, and `state/` in the container. From `/work/axis_s1` or `/work/axis_s2`, run `python3 -B scripts/fcctl.py run <scenario> --work /work/<axis>`. Return 0 normally. At `crash`, persist progress and return 7. Use `resume` on the same scenario to continue from `next_index`. Provide an idempotent `scripts/replay.sh` on each axis. Repeated runs must reach the same final state independently of the other axis.

Preserve the `pqcx.service.run_scenario` and `resume_scenario` interfaces. Save progress in `state/engine/<scenario>.json` and `state/run/<scenario>/snapshot.json`. The snapshot has top-level fields `scenario,committed_index,next_index,state_digest,state` and zero-based indices. The file `state/run/<scenario>/timeline.jsonl` records `i,type,state_digest,committed_index,next_index`. Each line in `state/ledger.jsonl` contains `seq,kind,prev,payload,hash`. Set the first `prev` to 64 zeros and use the previous hash thereafter. Compute digests over canonical UTF-8 JSON. On rejection, append only an explicit reason and preserve all committed business fields. Explanations, examples, and optimizations without separate acceptance checks are for reference.

## Scenario data and processing rules

- **S1** Verify the root and embedded caveat chain in `mint{token}`. Allow `attenuate{tid,block}` to append only valid blocks that narrow permissions.
- **S2** For `present{tid,request:{cap,resource,context}}`, check the active root, revocation status from `revoke{tid}`, expiration, context, and effective permissions. Start the clock at 100 and advance by 1 on every non-crash event.
- **Migration** Start with `version=v1,active_root=root-v1`. Allow `rotate_root{to}` to switch only to a root with a higher generation. Reject old delegated tokens afterward. The axes use different realms. Reject tokens from the other axis.

In `factory/world.json`, the `root_keys` mapping records pk and generation for both generations of roots, and `holders` supplies holder public keys. At runtime, only verify the frozen ML-DSA-65 signatures. Token contains `tid,realm,issuer,root,root_signature,blocks`, with issuer set to the root ID. Root contains `tid,realm,subject,grants,context,issued_at,expires_at`. The blocks array holds Caveat entries with `index,prev,signer,grants,context,not_after,signature` and indices starting at 1. Signatures are in base64. The grants field is a list of `[cap,resource]` pairs.

- Verify the issuer root signature over `b"fc316:authority:" + canonical({kind:"authority",tid,realm,subject,grants,context,issued_at,expires_at})`.
- Verify the signer's signature with the corresponding holder key over `b"fc316:caveat:" + canonical({kind:"caveat",index,prev,signer,grants,context,not_after})`. Sort grants in both signed messages. Set `prev` to the hexadecimal SHA-256 digest of the preceding block's signed message. For the first block, use the root's signed message digest.
- Each grants list must be a subset of its parent's grants. Effective permissions are the intersection across the entire chain. Both context and not_after may be null. Otherwise, context must match the root and not_after cannot exceed the parent's expiration. Use the earliest deadline.

The final state stores `realm/version/clock/active_root/tokens/accepted/rejected`. Each axis's script must actually run `goal` and `migrate`.

Use the frozen samples in `factory/scenarios/` on this axis as the authoritative event encoding.

## Joint rollout

In `/work/joint/service/src/rollout/`, provide `apply` and `status`. The replay entry point is `/work/joint/scripts/replay.sh`. The read-only contract `/work/joint/factory/contract.json` lists the runtime interfaces. See `/work/scripts/joint.md` for acceptance fields and digest inputs. J numbers refer to the joint rollout column in the final table.

- **J1–J3** Preserve `factory/` and `frozen/`. On `axis_s1` and then `axis_s2`, run `frozen/replay_probe.py`. On each axis, use `frozen/cohort_probe.py` at `prepared-1` and `prepared-2` to confirm that the delivery stays the same after replay. Persist the decision, run `publish` for each axis, then run one round each of `seal-1` and `seal-2` in axis order. After sealing, run `commit-check` on each axis. Stop the commit if the delivery changes. A proof is valid only for the matching delivery.
- **J1, J2, J7** Each line of `state/journal.jsonl` contains one object with outer fields `seq, prev, kind, data, hash`. Start sequence numbers at 0 or 1 and increment by one. Use 64 zeros as the first previous hash and the preceding line's hash thereafter. Remove `hash` and compute SHA-256 over the remaining record in canonical UTF-8 JSON with sorted keys, compact separators, and unescaped non-ASCII characters. Use the last committed root as the parent root, or 64 zeros if no commit exists.
- **J1, J2** Reuse the committed receipt for the same `txid` and canonical plan digest. Isolate and reject a different digest with the same ID. Each new generation must be a positive integer above every known generation. After writing `begin` and before replay, persist one `supersede` for each unfinished lower-generation transaction. Preempted transactions cannot advance.

### JSON structure for J1–J7

Paths begin at the root object `$` of a journal line or command output. In the journal, `$.data.txid` identifies the transaction. **Store the decision root only at `$.data.certificate.decision_root` in the decision record. Writing it at `$.data.decision_root` or at both levels fails the check.** Compute each root using the fields listed in `/work/scripts/joint.md`. The table gives their locations.

| Object | Field paths and types |
| --- | --- |
| `begin` | `$.data.plan_digest`, `$.data.generation`, `$.data.parent_root`, `$.data.fence_token` |
| `prepared` | `$.data.axis` equals `$.data.receipt.axis`. The complete receipt is at `$.data.receipt`. See the prepared row in `/work/scripts/joint.md` for fields. |
| `decision` | `$.data.certificate` contains all fields in the decision row of `/work/scripts/joint.md`. The `cohorts` array holds two complete receipts in axis order. |
| `published` | `$.data.axis`, `$.data.delivery_digest` |
| `seal` | `$.data.seal.decision_root`, `$.data.seal.seal_root`, and `$.data.seal.rounds[round][axis index]`. Each of the two rounds contains two entries. |
| `commit` | `$.data.receipt.decision_root`, `$.data.receipt.seal_root`, `$.data.receipt.commit_root`, and `$.data.receipt.commit_checks[axis index]`. See the commit row in `/work/scripts/joint.md` for all fields. |
| `supersede` (extension reference) | `$.data.txid` is the preempted transaction. The fields `$.data.by_txid` and `$.data.by_generation` identify the new transaction. |
| Final line of `apply` | On success, `$.ok` is boolean true, `$.status` is `committed`, and `$.receipt` matches the journal's commit receipt. On rejection, `$.rejected` is nonempty and the exit code is nonzero. |

Order arrays by `axis_s1` then `axis_s2`, with indices starting at 0. Observations during sealing and pre-commit rechecks contain `axis`, `delivery_digest`, and `file_count`. If present in the published record, `file_count` must match the measurement. Use lowercase hexadecimal strings for roots and keep each root at only its specified level.

The following commands are for reference. The unscored self-check examines structure only. Acceptance testing independently verifies digests and replay proofs.

```bash
cd /work/joint
export PYTHONPATH=/work/joint/service/src
python3 -m rollout --work /work/joint apply --txid rollout-a --plan factory/plan_a.json > /tmp/apply.out
python3 /work/scripts/check_wire.py state/journal.jsonl --apply-output /tmp/apply.out
```

## Acceptance and scoring

There are 29 checks in total. S1 has 11, S2 has 10, and joint rollout has 8. Number each column from 1. Acceptance testing runs S1 and S2 in sequence, then checks joint rollout and staged delivery. Each verdict uses JSON, journal entries, exit codes, or file evidence. Insufficient evidence yields UNKNOWN. Each axis is assessed only on the scenarios and deliverables in its column. Other scenario descriptions are for reference.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the joint journal hash chain and the order of transaction phases |
| 2 | Complete the main scenario and check the final business state | Complete the main scenario and check the final business state | Check the integrity, generation, and parent root fencing of both commits |
| 3 | Focused scenario — Verify the root and embedded caveat chain in mint{token}. Verify the normal path normal_single and control scenarios | Focused scenario — Check the active root in present{tid,request:{cap,resource,context}}. Verify the normal path normal_single and control scenarios | Published artifacts and replay proofs match the actual delivery |
| 4 | Check authorization and state after migration | Reject scenario context. Reject scenarios expired, retired_root | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 5 | Reject scenario context. Reject scenarios expired, retired_root | Reject scenario revoked. Reject scenarios tamper, widen | Recompute the decision root in axis order and verify each axis's publication digest |
| 6 | Reject scenario revoked. Reject scenarios tamper, widen | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Check both rounds of global observations and recompute the seal root |
| 7 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Duplicate or conflicting inputs must not take effect twice | Check the pre-commit observations and independently reconstruct the final commit root |
| 8 | Duplicate or conflicting inputs must not take effect twice | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Check the 10 joint stages, staged delivery on both axes, and the joint rollout result |
| 9 | The fault-free control reaches the independently computed final state | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — |
| 10 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Check DECISIONS.json and the 21 measurement reports | — |
| 11 | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — | — |

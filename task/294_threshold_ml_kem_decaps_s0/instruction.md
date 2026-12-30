# Share Commitments, Uniform Abort, and Implicit Rejection in Threshold ML-KEM Decapsulation

## Abstract

### Background

A decapsulation request is processed collaboratively by multiple parties. The result record includes the request generation, set of participants, and final state

### S1

Workspace is `/work/axis_s1`. Share commitment is bound to ciphertext

### S2

Workspace is `/work/axis_s2`. Reconstruction threshold, implicit rejection consistency, and result verification

### Joint

Use `/work/joint/scripts/replay.sh` to check delivery in the order `axis_s1` then `axis_s2` and complete two successive rollout generations. Use the normal commit receipts for the joint roots report.

### Unique JSON paths

Paths begin at the root `$` of each JSON object. The journal transaction ID is `$.data.txid`. In the decision record, store the decision root only at `$.data.certificate.decision_root`. Under `$.data.seal` in the seal record, reference the decision root and store `seal_root`. Under `$.data.receipt` in the commit record, store `decision_root`, `seal_root`, and `commit_root`. Keep all three roots out of the immediate fields of `$.data`. Successful `apply` output uses `$.receipt`. In the output of `status`, each transaction in `$.transactions` has a corresponding `receipt`.

See `/work/scripts/joint.md` for joint rollout fields and input formats.

### Deliverables and frozen files

- S1 items 2–10, S2 items 2–8 read their respective `state/run/<scenario>/snapshot.json`'s `$.state`. requests[request_id] contains epoch, ct_sha256, status, parties, and records ss_sha256 or token_sha256 based on the result.
- S1 check 12, S2 check 10, and J8 share the root entry point `/work/ladder_run.sh`. Run it with Bash from `/work`. Each business axis has 16 stages and joint has 10. Write results to each scope's `ladder/progress.json`. See `/work/scripts/delivery.md` for entry point and progress file formats.
- S2 check 11 examines `/work/DECISIONS.json` and 21 reports. Provide `/work/report_*.sh` in the root and write to `/work/report/`. Each per-axis report includes measurements from both S1 and S2.
- Under `axis_s1`, `axis_s2`, and `joint`, keep `factory/` and `frozen/` unchanged. Both business axes also freeze `scripts/fcctl.py`, `scripts/ready_probe.py`, `scripts/seed.py`, and `scripts/stack_up.sh`. Changing frozen files blocks the corresponding measurements. Implement business logic in each axis's `service/src/` and use its `scripts/replay.sh` for replay.

## Shared interfaces and business rules for both axes

The axes run sequentially in isolation. Each uses only its own `factory/`, `frozen/`, and `state/` in the container. From `/work/axis_s1` or `/work/axis_s2`, run `python3 -B scripts/fcctl.py run <scenario> --work /work/<axis>`. Return 0 normally. At `crash`, persist progress and return 7. Use `resume` on the same scenario to continue from `next_index`. Provide an idempotent `scripts/replay.sh` on each axis. Repeated runs must reach the same final state independently of the other axis.

Retain the `pqcx.service.run_scenario` and `resume_scenario` interface. `state/engine/<scenario>.json` and `state/run/<scenario>/snapshot.json` track progress, the snapshot root contains `scenario,committed_index,next_index,state_digest,state`, indexed from 0. `state/run/<scenario>/timeline.jsonl` records `i,type,state_digest,committed_index,next_index`. Each line of `state/ledger.jsonl` contains `seq,kind,prev,payload,hash`, the first `prev` is 64 zeros, followed by the hash of the previous entry, the digest is computed according to UTF-8 JSON specification. Reject by preserving submitted business fields, append only the uniformly defined `abort` record and update the abort counter. This record does not distinguish between failure reasons or participating parties. Remarks, examples, and optimizations not individually verified at acceptance nodes are for reference only.

## Scenario data and processing rules

- **Migration** Reject old ciphertext after share refresh.

`factory/world.json` provides only public data `kem`, `pk_b64`, `threshold`, `parties`, `epoch`, `ss_len`, `ct_len`, and `published`. Each authorized ciphertext digest `ct_sha256` corresponds to a dealing `{"epoch", "ss", "shares": {party: commitment}}`. `ss` is a commitment to the actual ML-KEM-768 decapsulation result (32 bytes), `shares` is a commitment to the Shamir shares (over GF(256)) from the parties. world contains no key or any shares.

Events are distinguished by `type`, fields are `decaps{request,epoch,ct,contributions[{party,epoch,share,commitment}]}` and `rotate{epoch,pk,ss_commitment,published}`. Binary content and digest are encoded in base64 or hexadecimal as per the frozen scenarios specification.

- Request `epoch` must equal the active epoch, and `ct_sha256` must appear in the active `published` dealing.
- Each contribution must satisfy `H("share",epoch,ct_sha256,party,share)` equaling the `shares[party]` of that dealing, and `H("contrib",epoch,request,ct_sha256,party,share)` equaling the `commitment` carried by the contribution.
- At least `threshold` different party shares pass validation. Duplicate parties are counted only once.
- Reconstruct a 32-byte secret at 0 using Lagrange in GF(256) and verify that `H("ss",dealing_epoch,ct_sha256,secret)` equals the dealing's `ss`.
- Any rejection is recorded as the same `abort` record, with the token determined solely by `(epoch,ct_sha256)` (implicit rejection consistency), and no specific failure reason or failing party is recorded. Original rejection records for all scenarios (including migration, retry, and recovery) contain only `epoch` (integer), `ct_sha256`, `status="abort"`, `token_sha256`, and `parties=[]`. The token is taken as the lowercase hexadecimal of `H("implicit-reject",epoch,ct_sha256)`.
- `rotate` Install a new ML-KEM key pair with a new `published`. After refresh, requests from the old epoch, contributions from the old epoch, and old ciphertexts must all be rejected.

Final state stores epoch, active `published`, per-request results (`status`, `ss_sha256` or `token_sha256`, `parties`), and counter.

Use the frozen samples in `factory/scenarios/` on this axis as the authoritative event encoding.

The top field of initial `state` is `kem,epoch,threshold,parties,pk_b64,published,requests,accepted,aborted,rotations`.

## Joint rollout

In `/work/joint/service/src/rollout/`, provide `apply` and `status`. The replay entry point is `/work/joint/scripts/replay.sh`. The read-only contract `/work/joint/factory/contract.json` lists the runtime interfaces. See `/work/scripts/joint.md` for acceptance fields and digest inputs. J numbers refer to the joint rollout column in the final table.

- **J1–J3** Preserve `factory/` and `frozen/`. On `axis_s1` and then `axis_s2`, run `frozen/replay_probe.py`. On each axis, use `frozen/cohort_probe.py` at `prepared-1` and `prepared-2` to confirm that the delivery stays the same after replay. Persist the decision, run `publish` for each axis, then run one round each of `seal-1` and `seal-2` in axis order. After sealing, run `commit-check` on each axis. Stop the commit if the delivery changes. A proof is valid only for the matching delivery.
- **J1, J2, J7** Each line of `state/journal.jsonl` contains one object with outer fields `seq, prev, kind, data, hash`. Start sequence numbers at 0 or 1 and increment by one. Use 64 zeros as the first previous hash and the preceding line's hash thereafter. Remove `hash` and compute SHA-256 over the remaining record in canonical UTF-8 JSON with sorted keys, compact separators, and unescaped non-ASCII characters. Use the last committed root as the parent root, or 64 zeros if no commit exists.
- **J1, J2** Reuse the committed receipt for the same `txid` and canonical plan digest. Isolate and reject a different digest with the same ID. Each new generation must be a positive integer above every known generation. After writing `begin` and before replay, persist one `supersede` for each unfinished lower-generation transaction. Preempted transactions cannot advance.

### JSON structure for J1–J7

Paths begin at the root object `$` of a journal line or command output. In the journal, `$.data.txid` identifies the transaction. **Store the decision root only at `$.data.certificate.decision_root` in the decision record. Writing it at `$.data.decision_root` or at both levels fails the check.** Compute each root using the fields listed in `/work/scripts/joint.md`. The table gives their locations.

| Object | Field paths and types |
| --- | --- |
| `begin` | `$.data.plan_digest`、`$.data.generation`、`$.data.parent_root`、`$.data.fence_token` |
| `prepared` | `$.data.axis` equals `$.data.receipt.axis`. The complete receipt is at `$.data.receipt`. See the prepared row in `/work/scripts/joint.md` for fields. |
| `decision` | `$.data.certificate` contains all fields in the decision row of `/work/scripts/joint.md`. The `cohorts` array holds two complete receipts in axis order. |
| `published` | `$.data.axis`、`$.data.delivery_digest` |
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

There are 31 checks in total. S1 has 12, S2 has 11, and joint rollout has 8. Number each column from 1. Acceptance testing runs S1 and S2 in sequence, then checks joint rollout and staged delivery. Each verdict uses JSON, journal entries, exit codes, or file evidence. Insufficient evidence yields UNKNOWN. Each axis is assessed only on the scenarios and deliverables in its column. Other scenario descriptions are for reference.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the joint journal hash chain and the order of transaction phases |
| 2 | Complete the main scenario and check the final business state | Complete the main scenario and check the final business state | Check the integrity, generation, and parent root fencing of both commits |
| 3 | Focused scenario — Bind share commitments to the ciphertext. Verify the normal path normal_single and control scenarios | Focused scenario — Check the reconstruction threshold, consistent implicit rejection, and result verification. Verify the normal path normal_single and control scenarios | Published artifacts and replay proofs match the actual delivery |
| 4 | Check authorization and state after migration | Reject scenarios implicit_reject, old_ciphertext. Reject scenarios stale_commitment, threshold | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 5 | Reject scenarios bad_share, binding. Reject scenarios duplicate_request, epoch | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 6 | Reject scenarios implicit_reject, old_ciphertext. Reject scenarios stale_commitment, threshold | Duplicate or conflicting inputs must not take effect twice | Check both rounds of global observations and recompute the seal root |
| 7 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject inputs from earlier generations after migration | Check the pre-commit observations and independently reconstruct the final commit root |
| 8 | Duplicate or conflicting inputs must not take effect twice | The fault-free control reaches the independently computed final state | Check the 10 joint stages, staged delivery on both axes, and the joint rollout result |
| 9 | Reject inputs from earlier generations after migration | Observed permissions and the frozen manifest remain unchanged across acceptance testing | — |
| 10 | The fault-free control reaches the independently computed final state | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — |
| 11 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Check DECISIONS.json and the 21 measurement reports | — |
| 12 | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — | — |

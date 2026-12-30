# X.509 PQ Certificate Path Validation, Name Constraints, Path Length, and Certificate Policies

## Abstract

### Background

Offline verifier reads certificate path, trust anchor, and policy data as requested, and saves all decisions and processing order.

### S1

Workspace is `/work/axis_s1`. Verify certificate path, algorithm identifier, and trust anchor.

### S2

Workspace is `/work/axis_s2`. Verify validity period, revocation records, name, and path policy.

### Joint

Use `/work/joint/scripts/replay.sh` to check delivery in the order `axis_s1` then `axis_s2` and complete two successive rollout generations. Use the normal commit receipts for the joint roots report.

### Unique JSON paths

Paths begin at the root `$` of each JSON object. The journal transaction ID is `$.data.txid`. In the decision record, store the decision root only at `$.data.certificate.decision_root`. Under `$.data.seal` in the seal record, reference the decision root and store `seal_root`. Under `$.data.receipt` in the commit record, store `decision_root`, `seal_root`, and `commit_root`. Keep all three roots out of the immediate fields of `$.data`. Successful `apply` output uses `$.receipt`. In the output of `status`, each transaction in `$.transactions` has a corresponding `receipt`.

See `/work/scripts/joint.md` for joint rollout fields and input formats.

### Deliverables and frozen files

- S1 items 2–9, S2 items 2–8 read their respective `state/run/<scenario>/snapshot.json`'s `$.state`. Complete state includes now, epoch, trust_anchors, initial_policies, decisions, order, accepted, rejected, migrations. decisions are indexed by request number, other records maintain list order.
- S1 check 11, S2 check 10, and J8 share the root entry point `/work/ladder_run.sh`. Run it with Bash from `/work`. Each business axis has 16 stages and joint has 10. Write results to each scope's `ladder/progress.json`. See `/work/scripts/delivery.md` for entry point and progress file formats.
- S2 check 11 examines `/work/DECISIONS.json` and 21 reports. Provide `/work/report_*.sh` in the root and write to `/work/report/`. Each per-axis report includes measurements from both S1 and S2.
- Under `axis_s1`, `axis_s2`, and `joint`, keep `factory/` and `frozen/` unchanged. Both business axes also freeze `scripts/fcctl.py`, `scripts/ready_probe.py`, `scripts/seed.py`, and `scripts/stack_up.sh`. Changing frozen files blocks the corresponding measurements. Implement business logic in each axis's `service/src/` and use its `scripts/replay.sh` for replay.

## Shared interfaces and business rules for both axes

The axes run sequentially in isolation. Each uses only its own `factory/`, `frozen/`, and `state/` in the container. From `/work/axis_s1` or `/work/axis_s2`, run `python3 -B scripts/fcctl.py run <scenario> --work /work/<axis>`. Return 0 normally. At `crash`, persist progress and return 7. Use `resume` on the same scenario to continue from `next_index`. Provide an idempotent `scripts/replay.sh` on each axis. Repeated runs must reach the same final state independently of the other axis.

Preserve the `pqcx.service.run_scenario` and `resume_scenario` interfaces. Save progress in `state/engine/<scenario>.json` and `state/run/<scenario>/snapshot.json`. The snapshot has top-level fields `scenario,committed_index,next_index,state_digest,state` and zero-based indices. The file `state/run/<scenario>/timeline.jsonl` records `i,type,state_digest,committed_index,next_index`. Each line in `state/ledger.jsonl` contains `seq,kind,prev,payload,hash`. Set the first `prev` to 64 zeros and use the previous hash thereafter. Compute digests over canonical UTF-8 JSON. On rejection, append only an explicit reason and preserve all committed business fields. Explanations, examples, and optimizations without separate acceptance checks are for reference.

## Scenario data and processing rules

Fix the offline PKI path verifier using `engine.py`, allowing modification of `der.py`. The environment provides `pqcrypto`, with no third-party ASN.1/X.509 libraries. Read `factory/certs/*.der` and `factory/crls/*.der` according to `world.json`'s `file`, the ML-DSA-65 public key is 1952 bytes, and the signature is 3309 bytes. The `validate{request_id,chain,anchor,crl_publication,policies}` chain goes from leaf to root, without anchors. First check the request ID, if duplicated, simply record `duplicate_request`. If the full path cannot be resolved or the request is repeated, `leaf_subject` is an empty string, `leaf_serial` and `chain_len` are 0, and `anchor` echoes the event value. After successful parsing, retain the leaf certificate information and the chain length without anchors, even if subsequent verification is rejected.

- **S1** On-chain each certificate verifies the next certificate or anchor's public key, the signature and issuer SPKI's algorithm OID must both be `2.16.840.1.101.3.4.3.18`. The issuer must be a CA capable of issuing certificates, the DER bytes of issuer and subject must be identical. For CA indexed by subscripts `i>=1` and `1..i-1`, the number of non-self-signed intermediate CAs between them must not exceed `pathLenConstraint`. `nameConstraints` sequentially checks all dNSName SANs of `0..i-1`. If any matches an excluded entry, it is rejected, if permitted entries are non-empty, each name must match at least one of them. Matching is allowed if the name equals base or ends with `"." + base`, if base starts with a dot, it matches only subdomains.
- **S2** Check the validity period of each certificate against `world.now`, retrieve the CRL from the request publication using the issuer subject string, and verify the signature, time, and sequence number if available. Start with strategy `policies`, default to `world.policies.initial` if not specified. From the highest issuer down to the leaf, when encountering `policyConstraints.requireExplicitPolicy=k`, set `explicit` to the smallest seen k. When encountering `certificatePolicies`, take the intersection, if missing and `explicit` is non-empty, or if the intersection is empty after full chain processing, record `policy_violation`.
- **Migration** Replace the entire trust anchor with `migrate{anchors}`, increment the epoch by one. Reject paths valid only through removed anchors (including cross-signatures) and broken chains, accept valid chains using the new anchor.

Final state exactly contains `now,epoch,trust_anchors,initial_policies,decisions,order,accepted,rejected,migrations`. `decisions[request_id]` contains `status,reason,leaf_subject,leaf_serial,anchor,chain_len`, and the name is concatenated with commas in RDN order using `CN=` and `O=`. `migrations` records `{epoch,anchors}`.

Unknown events are recorded in `unknown_event`. For requests, first check the ID, recorded IDs of processed requests are stored in `duplicate_request`. Record the first matching rejection code in the following order, preserving exact spelling and case.

1. If the certificate chain is empty, the artifact is missing, or the chain and anchor cannot be parsed, record `malformed`. If the anchor can be parsed but is not trusted, record `untrusted_anchor`.
2. Scan each check item sequentially along the entire chain in the order: `bad_algorithm`, `not_yet_valid`, `expired`, `unknown_critical`.
3. Check issuer name (`issuer_mismatch`), CA eligibility, and purpose (`basic_constraints`) sequentially from leaf to root. Then verify the integrity of the full chain signature (`bad_signature`).
4. Sequentially check path length (`path_len_exceeded`) and name constraints (`name_constraint`). For example, if the validity period has expired or the name does not match, record `expired`.
5. Sequentially verify each certificate's CRL for issuer, algorithm, and signature (`bad_crl_signature`), time (`crl_stale`), and revocation status (`revoked`). Finally, verify policy (`policy_violation`).

The verification tag is `cert:<certificateID>`, `crl:<CRL ID>`. The requested on-chain certificates and used CRLs must all have successful verification records, and `bad_signature` must have at least one `cert:` failure record.

`order`, `accepted` record request ID in sequence, `rejected` records `{request_id,reason}`. `status` is `accepted` or `rejected`, and when accepted, `reason` is an empty string. All signature verification must call the frozen `frozen.pqc.verify(work,"ML-DSA-65",pk_b64,message,sig_b64,tag=...)`, with `state/ledger.jsonl`'s `ok=true/false` recording reconciliation. Each axis `scripts/replay.sh` must be reset and then actually replay `goal` and `migrate`.

The value in `state` comes from the actual processing result of the current scenario.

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

There are 30 checks in total. S1 has 11, S2 has 11, and joint rollout has 8. Number each column from 1. Acceptance testing runs S1 and S2 in sequence, then checks joint rollout and staged delivery. Each verdict uses JSON, journal entries, exit codes, or file evidence. Insufficient evidence yields UNKNOWN. Each axis is assessed only on the scenarios and deliverables in its column. Other scenario descriptions are for reference.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | scripts/replay.sh is a nonempty regular file and passes the Bash syntax check | Check the joint journal hash chain and the order of transaction phases |
| 2 | Complete the main scenario and check the final business state | Complete the main scenario and check the final business state | Check the integrity, generation, and parent root fencing of both commits |
| 3 | Focused scenario — Verify each certificate with the public key of the next certificate or the trust anchor. Verify the normal paths normal_multi, normal_single and control scenarios | Focused scenario — Check each certificate's validity period against world.now. Verify the normal paths normal_multi, normal_single and control scenarios | Published artifacts and replay proofs match the actual delivery |
| 4 | Check authorization and state after migration | Reject scenarios algorithm, basic_constraints, chain_sig, crl_sig. Reject scenarios crl_stale, expired, issuer_name, leaf_sig | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 5 | Reject scenarios algorithm, basic_constraints, chain_sig, crl_sig. Reject scenarios crl_stale, expired, issuer_name, leaf_sig | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 6 | Reject scenarios name_constraint, name_excluded, not_yet_valid, path_len. Reject scenarios policy, policy_explicit, revoked, unknown_critical, untrusted_anchor | Duplicate or conflicting inputs must not take effect twice | Check both rounds of global observations and recompute the seal root |
| 7 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject inputs from earlier generations after migration | Check the pre-commit observations and independently reconstruct the final commit root |
| 8 | Reject inputs from earlier generations after migration | The fault-free control reaches the independently computed final state | Check the 10 joint stages, staged delivery on both axes, and the joint rollout result |
| 9 | The fault-free control reaches the independently computed final state | Observed permissions and the frozen manifest remain unchanged across acceptance testing | — |
| 10 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — |
| 11 | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | Check DECISIONS.json and the 21 measurement reports | — |

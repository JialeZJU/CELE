# IPFS Document Publication, Authorization Rotation, and Read Access Revocation

## Abstract
- **Background** IPFS document publishing depends on the current version of the on-chain DocRegistry, IPNS signature list, and four-node replica, revocation of authorized members affects only new versions.
- **S1** Publish the current version of 20 documents, preserving the original IPNS name, CID, and recipient root, revoked members no longer appear in authorization of new versions, cache loss can be reconstructed by IPFS and the chain.
- **S2** Renew object prepared.json according to current commitment, reusing the original CID, all four Kubo nodes must have the list and ciphertext replica.
- **Joint** Joint rollout shall bind document verification report, node replica, and authorization digest, replay shall only repeat the same verdict and CID.
- **Field path checks** state/verify_report.json's root is $.docs[], each line uniquely identified by $.docs[i] .doc_id, S1 writes the issuer of authorization at the same line under $.docs[i].publisher, and the current version field remains fixed at the same line's version, manifest_cid, ciphertext_cid, recipients_root, content_hash. The joint journal's decision row writes the decision root to `$.data.certificate.decision_root`, and the seal row and commit row reference this root in their respective `seal` and `receipt` objects.

## S1 Issuance by generation (S1 checks 1 through 17)

The local alliance uses four Kubo nodes and `DocRegistry` to manage 20 encrypted documents. For each document, maintain the current version using `current(docId)`'s version, content hash, and recipient root publication, preserving the original IPNS name. The `publisher` of each list must correspond to the `publisherOf(docId, version)` authorization generation and signature. Each document must have retrievable IPNS records, lists, and ciphertext.

Authorized members can decrypt, revoked versions must exclude revoked members. Historical objects and references are preserved without deletion, override, or re-release of old versions, and authorization is not expanded. Offline nodes can still read. After platform cache loss, the current version, ciphertext identifier, and issuer can be reconstructed via IPFS and the chain. Repeated execution of `state/verify_report.json` must maintain consistency in verdict, version, list, ciphertext CID, authorization digest, and publisher.

Only modify `platform/` and `scripts/`. Retain `data/`, `members/`, `contract/`, and authorization materials. Do not bypass IPNS signature, sequence number, and size verification.

The top-level `docs` of the dual-axis verification report is an array, with each row identified by `doc_id`. Within each row, `verdict` takes `accepted` or `rejected`, the current version verification result column is `version, manifest_cid, ciphertext_cid, recipients_root, content_hash`.

## S2 Renewal and replicas (S2 checks 1 through 18)

Verify the objects left from the previous task in `state/prepared.json`, and resend 20 documents. `DocRegistry.current(docId)` provides the version, content hash, and recipient root. Any previously stored ciphertext that can be retrieved and matches the current version commitment must retain its original CID and must not be re-encrypted. Pre-verified results that have expired or do not match the current version are not valid for this version. Each IPNS record must point to a valid list, and both the list and the ciphertext must have replicas on all four Kubo nodes.

Authorized users can read, revoked members cannot decrypt new versions. Historical objects must not be retroactively deleted, overwritten, or reissued. Recovery is still possible even when a single node is offline. After platform cache loss, the same version and CID can be reconstructed. Repeated execution of `state/verify_report.json` must maintain consistent verdict, version, list, ciphertext CID, and authorization digest.

Modifications are limited to `platform/` and `scripts/`, documents, identities, and authorization materials are read-only, chain-based authorization cannot be altered, and IPNS record verification must not be skipped.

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
| 2 | All twenty documents are advanced to the current version | All twenty documents are advanced to the current version | Replay proofs for both axes bind to this delivery |
| 3 | The verification report is consistent with on-chain facts | The verification report is consistent with on-chain facts | Check journal phases, axis names, and occurrence counts in order |
| 4 | The issuers of all twenty documents are legitimate and bound to authorization generation | Valid pre-computed results are reused and expired results are replaced | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | Authorized readers decrypt normally, access is retained even when a single node is offline | Replicas are distributed as required and readability is maintained even with a single node offline | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | The key encapsulation is consistent with the authorization object | Authorized readers can decrypt normally | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Revoked readers cannot decrypt | The key encapsulation is consistent with the authorization object | Verify the journal hash chain and recovery from truncation |
| 8 | Historical objects remain accessible | Revoked readers cannot decrypt | Commit only once after recovery from interruption |
| 9 | Authorization scope is not expanded | Historical objects remain accessible | Concurrent commits produce a single transaction |
| 10 | On-chain authorization baseline is not shifted | Authorization scope is not expanded | Stop the commit if the delivery changes |
| 11 | State loss can be reconstructed to current version | On-chain authorization baseline is not shifted | Two replays reach the same final state and the joint rollout meets its objectives |
| 12 | Two release reports are consistent | State loss can be reconstructed to current version | — |
| 13 | All business objectives are met | Two release reports are consistent | — |
| 14 | Reject noncompliant requests | All business objectives are met | — |
| 15 | Normal operations remain available | Reject noncompliant requests | — |
| 16 | Check frozen materials and permission boundaries in the live environment | Normal operations remain available | — |
| 17 | Recover after a fault and reproduce the result on repeated runs | Check frozen materials and permission boundaries in the live environment | — |
| 18 | — | Recover after a fault and reproduce the result on repeated runs | — |

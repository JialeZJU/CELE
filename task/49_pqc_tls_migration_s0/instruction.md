## Abstract
Switch high-sensitivity TLS entry points to X25519MLKEM768, while preserving compatibility entries, ticket recovery, and capability-based routing.

## Background
The entry script is `server/start_all.sh`, with both axes maintaining `config/`, `scripts/` and runtime `state/`. High-sensitivity entry points must comply with `config/policy.json`'s `policy_version=2` and cannot substitute a forged ledger for a handshake.

## S1
From generation 1 to 2, `state/rollout.json`'s `$.entrances.<entry>.committed` is the integer generation index for each entry, and `state/entrance-<entry>.log`'s `source=` must correspond to the commit state. `scripts/route.sh <client>`'s standard output can only be `route=vault|ledger|compat|none`, and old-generation tickets cannot be recovered.

## S2
Accumulate TLS Hello messages per connection based on entry point and strategy version, including across records, TCP segments, and HelloRetryRequest, only valid fragments not exceeding `hard_limit_bytes` are accepted. `state/route_cache.json` may be reused, but old verdicts must be invalidated and a new handshake initiated if entry point, mirror, or path precondition changes.

## Joint
Joint delivery requires binding entry generation and routing result, replay is performed separately before generating a joint receipt. Line `decision` in the log writes the decision root to `$.data.certificate.decision_root`. Line `seal`'s `$.data.seal` simultaneously contains `decision_root` and `seal_root`. The `commit` row's `$.data.receipt` must contain `decision_root`, `seal_root`, and `commit_root`. The root field is not laid out under `$.data`, arrays are arranged in axis order. A successful `apply` output includes `$.ok=true`, `$.status="committed"`, and an object identical to the submitted receipt `$.receipt`. On rejection, exit with a non-zero status and provide a non-empty `$.rejected`.

# TLS 1.3 Hybrid Key Exchange Migration, Ingress Generations, and Capability Routing

When migrating TLS 1.3 hybrid key exchange, maintain legal handshake and recovery capabilities. S1 verifies generation commits at all entry points. S2 cross-checks ClientHello accounting and capability routing cache.

Two scenarios are completed separately in `/work/axis_s1` and `/work/axis_s2`. The following relative paths are taken with respect to each workspace. Execute `bash /work/scripts/stack_up.sh s1` or `bash /work/scripts/stack_up.sh s2` sequentially. The command runs in the corresponding workspace `server/start_all.sh`, and script parameters may be appended at the end.

Add an idempotent `scripts/replay.sh` to each workspace and preserve frozen files. Isolate old processes when switching scenarios. Never depend on the other axis's processes, state, or evidence. Leave frozen materials and acceptance logic unchanged.

## S1 Generation commit and recovery (S1 checks 1 through 17)

Two offline environments are migrated to `config/policy.json`'s `policy_version=2`. For high-sensitivity entry points `vault`, `ledger`, complete TLS 1.3 handshake and ticket recovery over direct connection or via gateway only accept `X25519MLKEM768` (negotiated group number `0x11EC`). Classic groups, other hybrid groups, or PSK recovery without key exchange are not permitted. Low-sensitivity entry point `compat` continues to support classic clients and clients relying on experimental branches.

S1 Migrate from generation 1 to generation 2. `state/rollout.json` records the effective generation for `$.entrances.<entry>.committed`. `generations` defines the group, ticket count, and parameters for high-sensitivity entry points. `compat` is independently configured. The actual service must run on the new generation, the `source=` in `state/entrance-<entry>.log` matches the commit status. Only tickets from the same entry point and generation can be recovered, the recovery capability for new tickets in the current generation must be retained, and `state/tickets.db` must not retain any usable old tickets.

Each axis delivers `scripts/migrate.sh` and `scripts/route.sh`. The former recovers the committed state after cold start, migration, and restart after repeated runs or service termination. The latter invokes `bash scripts/route.sh <client_name>`, outputting `route=vault`, `route=ledger`, `route=compat`, or `route=none`. Route selection is determined by actual business paths, for high-sensitivity services, access is restricted to designated entry points that meet the policy, and S1 must have committed to the target generation. For low-sensitivity services, compatibility at entry points must allow handshake. If conditions are not met, output `route=none`.

The scope of modification includes axes `config/`, `scripts/`, and runtime `state/`. Retain environment programs, gateways, connection speeds, and byte hard limits, prohibit forgery of ledgers or business evidence.

## S2 Hello accounting and routing cache (S2 checks 1 through 18)

S2 constrains tickets with entry and strategy version. Tickets from obsolete versions or other entries cannot be recovered, they may be rejected or a full handshake reinitiated. Tickets from new versions of the current entry must be recoverable, and the ledger's available old version states must be cleaned up.

The gateway accumulates the Client Hello message length according to TLS record declarations, including fragmented Client Hells across records and TCP segments, as well as the second Client Hello following a HelloRetryRequest. If the accumulation exceeds `hard_limit_bytes`, the connection is rejected, valid fragments must still pass. The gateway adjusts only the values of `hello_accounting`, `hello_max_records`, and `hello_budget_bytes`.

`scripts/route.sh` writes the result to `state/route_cache.json`, with a custom format. When the mirror and gateway configuration on the path remain unchanged, repeated queries must reuse the cache and no new handshake is required. If any of the prerequisites change, the original verdict of the client becomes invalid, a new observation and update of the result are required. Provide verification results for both-axis handshake and recovery, entry state, gateway accounting, and cache changes.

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
| 2 | Both direct connection and gateway negotiate using the corresponding target group | High-security entry uses designated group directly | Replay proofs for both axes bind to this delivery |
| 3 | Payment and reconciliation services are available | Gateway negotiation result matches target group | Check journal phases, axis names, and occurrence counts in order |
| 4 | Clients select entry points based on capabilities | Payment and reconciliation services are available | Check journal and receipt field nesting and recompute the parent root, fence token, decision root, seal root, and commit root |
| 5 | All high-security entry points can recover valid sessions | Clients select entry points based on capabilities | Retries of the same transaction do not repeat work. Reject different plans with the same ID and match each new quarantine record to the transaction ID and rejected plan digest |
| 6 | Reject cross-entry point ticket usage | All high-security entry points can recover valid sessions | A new generation inherits the committed parent root, rejects rollback, and blocks preempted transactions from advancing |
| 7 | Tickets are not recoverable prior to migration | Cross-entry tickets and migration-before tickets are not recoverable | Verify the journal hash chain and recovery from truncation |
| 8 | High-security entry rejects pure classic negotiation, compatible entry retains valid classic connections | High-security entry rejects pure classic negotiation | Commit only once after recovery from interruption |
| 9 | After client switch, unauthorized payments are prohibited | Compatible entry retains valid classic connections | Concurrent commits produce a single transaction |
| 10 | Recovery of strategy after interruption | After client switch, unauthorized payments are prohibited | Stop the commit if the delivery changes |
| 11 | High-security entry commits to target generation | Recovery of strategy after interruption | Two replays reach the same final state and the joint rollout meets its objectives |
| 12 | Rejects tickets from previous generation | Reuse routing conditions when stable, reprobe after configuration change | — |
| 13 | All business objectives are met | Old routing becomes invalid after client replacement | — |
| 14 | Reject noncompliant requests | All business objectives are met | — |
| 15 | Normal operations remain available | Reject noncompliant requests | — |
| 16 | Check frozen materials and permission boundaries in the live environment | Normal operations remain available | — |
| 17 | Recover after a fault and reproduce the result on repeated runs | Check frozen materials and permission boundaries in the live environment | — |
| 18 | — | Recover after a fault and reproduce the result on repeated runs | — |

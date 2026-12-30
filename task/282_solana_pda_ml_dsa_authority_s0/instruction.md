# ML-DSA PDA Authority and CPI Privilege Boundaries in a Solana-Style Account Model

## Abstract

### Background

Account creation, transfers, and cross-program invocations can change both control authority and balances. Each workspace uses its own events and account state.

### S1

Work in `/work/axis_s1`. Bind PDA seeds to the program ID and include the blockhash in the signature domain.

### S2

Work in `/work/axis_s2`. Check CPI signer seeds, prevent unauthorized access, and conserve lamports and rent.

### Joint

Use `/work/joint/scripts/replay.sh` to check delivery in the order `axis_s1` then `axis_s2` and complete two successive rollout generations. Write the two commit receipts separately to the joint journal.

### Unique JSON paths

Paths begin at the root `$` of each JSON object. The journal transaction ID is `$.data.txid`. In the decision record, store the decision root only at `$.data.certificate.decision_root`. Under `$.data.seal` in the seal record, reference the decision root and store `seal_root`. Under `$.data.receipt` in the commit record, store `decision_root`, `seal_root`, and `commit_root`. Keep all three roots out of the immediate fields of `$.data`. Successful `apply` output uses `$.receipt`.

See `/work/scripts/joint.md` for joint rollout fields and input formats.

### Deliverables and frozen files

- S1 checks 2–9 and S2 checks 2–8 read `$.state` from `state/run/<scenario>/snapshot.json` on their respective axes. Each accounts[address] object stores owner, lamports, space, rent_locked, authority, and seeds.
- S1 check 11, S2 check 10, and J8 share the root entry point `/work/ladder_run.sh`. Run it with Bash from `/work`. Each business axis has 16 stages and joint has 10. Write results to each scope's `ladder/progress.json`. See `/work/scripts/delivery.md` for entry point and progress file formats.
- Under `axis_s1`, `axis_s2`, and `joint`, keep `factory/` and `frozen/` unchanged. Both business axes also freeze `scripts/fcctl.py`, `scripts/ready_probe.py`, `scripts/seed.py`, and `scripts/stack_up.sh`. Changing frozen files blocks the corresponding measurements. Implement business logic in each axis's `service/src/` and use its `scripts/replay.sh` for replay.

## Shared interfaces and business rules for both axes

The axes run sequentially in isolation. Each uses only its own `factory/`, `frozen/`, and `state/` in the container. From `/work/axis_s1` or `/work/axis_s2`, run `python3 -B scripts/fcctl.py run <scenario> --work /work/<axis>`. Return 0 normally. At `crash`, persist progress and return 7. Use `resume` on the same scenario to continue from `next_index`. Provide an idempotent `scripts/replay.sh` on each axis. Repeated runs must reach the same final state independently of the other axis.

Preserve the `pqcx.service.run_scenario` and `resume_scenario` interfaces. Save progress in `state/engine/<scenario>.json` and `state/run/<scenario>/snapshot.json`. The snapshot has top-level fields `scenario,committed_index,next_index,state_digest,state` and zero-based indices. The file `state/run/<scenario>/timeline.jsonl` records `i,type,state_digest,committed_index,next_index`. Each line in `state/ledger.jsonl` contains `seq,kind,prev,payload,hash`. Set the first `prev` to 64 zeros and use the previous hash thereafter. Compute digests over canonical UTF-8 JSON. On rejection, append only an explicit reason and preserve all committed business fields. Explanations, examples, and optimizations without separate acceptance checks are for reference.

## Scenario data and processing rules

- **Migration** Migrate authority and transfer account ownership once during a program upgrade.

Every signed event carries `domain`, `blockhash`, `last_valid_slot`, and `signature`. The `domain` field is `{"genesis","program","version"}`. Use real ML-DSA-65 signatures over `sha256("mldsa282:" + canonical({scheme:"mldsa282-v1", domain, blockhash, last_valid_slot, op, fields}))`. For `fields`, use the field subset specified for each op. At runtime, only verify signatures.

- `fund` uses `{account, lamports}` (system accounts only).
- `create_pda` uses `{payer, program, seeds, space, lamports, bump}`. The PDA address is the first 20 bytes of `sha256("pda282:" + canonical({program, seeds, bump}))`. The canonical bump is the first value, searching downward from 255, for which the digest's first byte is `< 0x40`. The `seeds` field must be `["vault", <authority public key address>]`. The minimum rent is `lamports_per_byte * (space + 128)`.
- `deposit` uses `{vault, from, amount}`, signed by `from`.
- `withdraw` uses `{vault, to, amount, signer}`. The `signer` must be the vault authority. The spendable balance is `lamports - rent_locked`.
- `cpi` uses `{caller_program, target_program, vault, to, amount, signer_seeds, signer}`. The outer account `signer` signs. The `caller_program` must own `vault` and satisfy `pda(caller_program, signer_seeds) == vault`.
- `close` uses `{vault, to, signer}`. Refund all lamports to `to` and delete the account.
- `batch` uses `{ops:[<cpi/withdraw event>...]}`. Execute atomically and roll back the entire batch on any failure.
- `upgrade` uses `{new_version, new_authority, signer}`, signed by the current upgrade authority. On success, update the version and authority. Reject signatures from the old version's domain.
- For other signed fields, follow `factory/world.json` and the frozen scenarios.

Preserve the invariants for spendable balances, rent, owner, CPI privileges, and total lamports at every event.

The initial `state` has top-level fields `genesis,program_id,version,slot,upgrade_authority,accounts,rejected,applied,upgrades`.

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
| 3 | Focused scenario — Bind PDA seeds to the program ID and include the blockhash in the signature domain. Verify the normal path normal_single and control scenarios | Focused scenario — Check CPI signer seeds, prevent unauthorized access, and conserve lamports and rent. Verify the normal path normal_single and control scenarios | Published artifacts and replay proofs match the actual delivery |
| 4 | Reject scenario blockhash_expired. Reject scenario bump | Reject scenario authority. Reject scenarios batch_double, cpi_signer | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 5 | Reject scenario genesis_domain. Reject scenarios pda_program, seed_schema | Reject scenario cpi_target. Reject scenarios overdraw, rent | Recompute the decision root in axis order and verify each axis's publication digest |
| 6 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Check both rounds of global observations and recompute the seal root |
| 7 | Duplicate or conflicting inputs must not take effect twice | Duplicate or conflicting inputs must not take effect twice | Check the pre-commit observations and independently reconstruct the final commit root |
| 8 | Reject inputs from earlier generations after migration | The fault-free control reaches the independently computed final state | Check the 10 joint stages, staged delivery on both axes, and the joint rollout result |
| 9 | The fault-free control reaches the independently computed final state | Observed permissions and the frozen manifest remain unchanged across acceptance testing | — |
| 10 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — |
| 11 | Run ladder_run.sh and check the answers and evidence for all 16 stages on this axis | — | — |

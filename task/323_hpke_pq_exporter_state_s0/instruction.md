# Info/PSK Binding, Exporters, and Sequence Numbers in HPKE PQ Modes

## Abstract

### Background

The HPKE service stores configuration and message progress separately for each context. Each axis recovers service state from its own event stream. Joint receipts from two generations identify the versions actually published.

### S1

Run `bash /work/scripts/stack_up.sh s1 --reset` to initialize `/work/axis_s1`. This axis covers encap binding and info/PSK mixing.

### S2

Run `bash /work/scripts/stack_up.sh s2 --reset` to initialize `/work/axis_s2`. This axis covers exporter context, sequence numbers, and nonces.

### Joint

From `/work/joint` run `bash scripts/replay.sh` to bind the deliveries in the order `axis_s1` then `axis_s2`. The two generations correspond to `rollout-a` and `rollout-b`. Use the first generation's commit root as the second generation's parent root.

## Workspaces and interfaces

Use only local materials in the container. In `/work/axis_s1` and `/work/axis_s2`, repair the respective `service/src/pqcx/` and provide an idempotent `scripts/replay.sh` on each axis. The axes run sequentially and are assessed independently. Never use the other axis's processes, state, or evidence. The command `bash /work/scripts/stack_up.sh s1 --reset` (or `s2`) resets that axis's `state/` and preserves `service/` and `ladder/`. Keep each scope's `factory/` and `frozen/` unchanged, along with the frozen control, initialization, startup, and probe scripts. Frozen directories must contain no `__pycache__` or `*.pyc`.

Both axes process events one line at a time from `factory/scenarios/*.jsonl`. Preserve `service.run_scenario`, `resume_scenario`, and the existing CLI. Normally return 0. On `crash`, persist progress and return 7, then use `resume` to continue from `next_index`. Store the snapshot in `state/run/<scenario>/snapshot.json` with top-level fields `scenario,committed_index,next_index,state_digest,state`. Compute SHA-256 over canonical UTF-8 JSON with sorted keys and compact separators. On rejection, append a reason object containing `why` to the `state.rejected` array and preserve committed state. Each axis's `scripts/replay.sh` must replay `goal` then `migrate` sequentially.

**Snapshot fields** Paths start at `$.state`. The symbol `*` denotes each value in an object and `[]` denotes an array element. Store the top-level mode separately from contexts.*.mode. Each context has separate exports and seals arrays. See `/work/scripts/snapshot_schema.json` and run `python3 /work/scripts/check_snapshot.py /work/axis_s1/state/run/goal/snapshot.json` to check for common missing keys, container types, and digest errors. For S2, substitute its axis directory. This self-check is advisory. Independent replay verifies the business values.

### JSON paths

Journal records and command outputs each start at their own root `$`. Store the decision root only at `$.data.certificate.decision_root`, the seal root only at `$.data.seal.seal_root`, and the commit root only at `$.data.receipt.commit_root`. For example, omit `$.data.decision_root` from the decision event. Preserve references to existing roots in later seal and commit events as specified in the contract. The axis order is `axis_s1` then `axis_s2`.

**Delivery entry point** Follow `/work/scripts/delivery.md` to provide `/work/ladder_run.sh` in the workspace root and complete the stage records for both business axes and joint rollout.

## Scenario and state fields

- **Migration** Reject old contexts after recipient key rotation.

The canonicalization function is `canonical(x) = json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")`. The server is the HPKE recipient. The file `factory/world.json` contains `recipient`, `sender`, `mode` (1 = PSK), `info_hex`, `psk_id`, `generation`, `current_key`, and `keys{gen1,gen2 → {key_id, kem_pk}}`. The read-only `factory/hpke_keys.json` stores two generations of ML-KEM-768 private keys and PSKs.

Use an RFC 9180-style key schedule with `SUITE = b"HPKE" || kem_id || kdf_id || aead_id`, KEM=0x0020, KDF=0x0001, and AEAD=0x0001.

- `LabeledExtract(salt, label, ikm) = HMAC-SHA256(salt or 32×0, b"HPKE-v1" || SUITE || label || ikm)`.
- `LabeledExpand(prk, label, info, L) = HKDF-Expand(prk, I2OSP(L,2) || b"HPKE-v1" || SUITE || label || info, L)`.
- Compute `psk_id_hash = LabeledExtract(b"", b"psk_id_hash", psk_id)`, `info_hash = LabeledExtract(b"", b"info_hash", info)`, and `context = byte(mode) || psk_id_hash || info_hash`. Use `secret = LabeledExtract(ss, b"secret", psk)` with an empty psk in Base mode. Then compute `key = LabeledExpand(secret, b"key", context, 32)`, `base_nonce = LabeledExpand(secret, b"base_nonce", context, 12)`, and `exporter_secret = LabeledExpand(secret, b"exp", context, 32)`.
- Use real bytes for the HPKE framework, HKDF, and ML-KEM. Model AEAD deterministically with HMAC-SHA256, truncating `keystream = HMAC(key, b"ks" || nonce || counter)`. Use `sealed = ct || HMAC(key, b"tag" || nonce || aad || ct)[:16]`.
- For `seq_nonce(base, seq)`, XOR the last 8 bytes of `base_nonce` with `seq` in big-endian order.
- `exporter_value(secret, context, label, L) = HKDF-Expand(secret, b"hpke-exporter" || I2OSP(len(context),2) || context || b"\0" || label, L)`.

Maintain recipient state according to the following events.

- `open` uses `{context_id, mode, info_hex, info_hash, key_id, enc, secret_hex, secret_hash, psk_id, psk_hex, ciphertext, aad, exporter_context}`. Require `mode` to equal the mode in world. Require `info` to equal `world.info_hex` and `sha256(info)` to equal `info_hash`. In PSK mode, match the frozen `psk_id`/`psk`. Require `key_id` to identify the current recipient key. Obtain `ss` through ML-KEM-768 decapsulation and compare `sha256(ss)` with `secret_hash`. Never trust `secret_hex`. Use `seq_nonce(base_nonce, 0)` to open `ciphertext` with AAD, then establish the context. Set `generation = current generation`, `export_seq = 0`, and `recv_seq = 1` and save the bound `exporter_context`.
- `export` uses `{context_id, seq, label, length, exporter_context, expected}`. Require a context from the current key generation. Require `seq` to equal `export_seq` and the requested `exporter_context` to match the context bound at setup. The server recomputes `exporter_value` and checks its hexadecimal encoding against `expected`. On success, apply `export_seq += 1`.
- `seal` uses `{context_id, seq, aad, ciphertext}`. Require a context from the current key generation. Require `seq` to equal `recv_seq` and open with the corresponding nonce. On success, apply `recv_seq += 1`.
- `rotate` uses `{generation, key, key_id}`. Require a strictly higher generation and a key/key_id pair matching world. Update `current_key` on rotation. Reject exporter and seal operations on pre-rotation contexts while allowing new contexts opened under the new generation's key.
- The driver handles `crash`. After a crash, continue only from the saved `next_index` position.

### Event fields and rejection records

The initial `state` has top-level fields `recipient,sender,mode,info,psk_id,generation,current_key,keys,contexts,rejected,applied`. On rejection, append to `rejected` the object `{"why":"<reason>"}` and preserve committed business state.

Rejection reasons appear in check order for each branch. For mutually exclusive branches, check only the branch taken.

| Event or check | Rejection reasons |
| --- | --- |
| `open` | `missing context id`, `context already exists`, `recipient key id mismatch`, `malformed mode`, `mode mismatch`, `info mismatch`, `info hash mismatch`, `psk mismatch`, `malformed encapsulation`, `kem decapsulation failed`, `kem secret mismatch`, `malformed ciphertext`, `aead open failed` |
| `export` | `malformed export`, `bad export length`, `exporter sequence mismatch`, `exporter context mismatch`, `exporter value mismatch` |
| `seal` | `malformed seal`, `nonce sequence mismatch`, `malformed ciphertext`, `aead open failed` |
| `rotate` | `malformed rotation`, `unknown rotation key`, `rotation key id mismatch`, `rotation rollback` |

## Joint rollout

In `/work/joint/service/src/rollout/`, retain the `apply` and `status` interfaces. Treat `factory/contract.json` and `frozen/` as read-only. In the order `axis_s1` then `axis_s2`, run `replay_probe.py` on each axis. Then use `cohort_probe.py` to complete `prepared-1`, `prepared-2`, `publish`, `seal-1`, `seal-2`, and `commit-check` in order. Stop the commit if the delivery digest changes.

See `/work/scripts/joint.md` for the journal and receipt fields for each transaction. Each line of `state/journal.jsonl` contains `seq`, `prev`, `kind`, `data`, and `hash`. The initial predecessor is 64 zeros. Compute each line's digest over canonical JSON after removing `hash`. Use `python3 /work/scripts/check_wire.py` to check field locations.

## Acceptance and scoring

There are 27 mandatory checks in total. S1 has 9, S2 has 9, and joint rollout has 9. Each column is numbered consecutively. All checks must pass for the task to pass.

| No. | S1 | S2 | Joint rollout J |
| ---: | --- | --- | --- |
| 1 | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | The replay entry point exists and is nonempty. The replay script passes the Bash syntax check | Verify sequence numbers, predecessors, and per-line digests in both normal rollout journals. Check that each phase occurs exactly once in contract axis order for both generations of transactions |
| 2 | Complete the main scenario and check the final business state. Focused scenario — encap binding and info/PSK mixing | Complete the main scenario and check the final business state. Focused scenario — Exporter context, sequence numbers, and nonces | Check both success receipts and the plan identities for generations one and two. Recompute the zero parent root, the previous commit root, and the fence tokens for both generations |
| 3 | Verify the normal path normal_single and control scenarios. Check authorization and state after migration | Verify the normal path normal_single and control scenarios. Check authorization and state after migration | Compare the independently replayed final states for the goal and migration scenarios on both axes |
| 4 | Reject scenario info. Reject scenario key_id | Reject scenario export_context. Reject scenario export_expected | Force the probes to run on both axes and remeasure the delivered bytes at each phase |
| 5 | Reject scenario mode. Reject scenarios psk, secret | Reject scenario export_seq. Reject scenarios old_context, seal_nonce | Check the file count, replay proof, and runtime environment in each prepare receipt |
| 6 | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Reject an invalid suffix after a valid prefix. Preserve atomicity under two simultaneous errors | Recompute the decision root in axis order and verify each axis's publication digest |
| 7 | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Duplicate or conflicting inputs must not take effect twice. Reject inputs from earlier generations after migration | Check both rounds of global observations and recompute the seal root |
| 8 | The fault-free control reaches the independently computed final state | The fault-free control reaches the independently computed final state | Check the pre-commit observations and independently reconstruct the final commit root |
| 9 | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Observed permissions and the frozen manifest remain unchanged across acceptance testing | Joint stage verification and both answer chains are complete |

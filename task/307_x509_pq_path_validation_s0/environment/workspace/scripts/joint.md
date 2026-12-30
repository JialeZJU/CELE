# Joint rollout inputs and outputs

The grader checks the following formats during joint rollout. Paths beginning with $ start at the root of a JSON object. See `factory/contract.json` for command interfaces. Write diagnostics to stderr.

## Normal rollout

From `/work/joint` run `bash scripts/replay.sh`. First run `rollout-a` with `factory/plan_a.json`, then `rollout-b` with `factory/plan_b.json`. Replay and `status` must exit successfully. A successful `apply` returns JSON containing `$.ok = true`, `$.status = "committed"`, and `$.receipt`. The receipt must match `$.data.receipt` in the corresponding commit record.

For the joint roots report, query `status` after a normal rollout and read `$.transactions`. Index by transaction name or use an array of objects containing `txid`. Each transaction's `receipt` holds its commit receipt. Write one line of UTF-8 JSON to stdout. The capture limit is 1 MiB.

## Journal and receipts

Each line of state/journal.jsonl contains {seq,prev,kind,data,hash}. End every line with a newline, including the last. Start seq at 0 or 1 and increment by one. Initialize prev with 64 zeros and then use the previous line's hash. Compute hash as the canonical digest of the entire object without its hash key. Use compact UTF-8 JSON, sort keys, leave non-ASCII characters unescaped, and encode SHA-256 in lowercase hexadecimal. All entries below are relative to $.data in a journal line and must include txid. Prepare, publish, observe, and recheck in axis_s1 then axis_s2 order.

| kind | Fields and values |
| --- | --- |
| begin | Include txid, generation, plan_digest, parent_root, and fence_token. Set plan_digest to the canonical digest of the plan object, parent_root to the zero root or previous generation's commit_root, and fence_token to the canonical digest of the object formed by the first four fields |
| prepared, once per axis | Include axis and receipt. The receipt contains axis, root, delivery_digest, file_count, replay_proof, transcript_digest, runtime_contract_digest, and launcher_digest. Set root to the axis path in the plan. Use measurements from the independent probes and set replay_proof to the proof returned by forced replay |
| decision | Build certificate from the five identity fields above and the cohorts array of both prepared receipts. Add the canonical digest of this object only at $.data.certificate.decision_root |
| published, once per axis | Include axis and delivery_digest. If present, file_count must match the measurement |
| seal | Build seal from txid, generation, fence_token, decision_root, and rounds. Add the canonical digest of this five-field object only at $.data.seal.seal_root. The rounds array has two rounds, each an array of {axis,delivery_digest,file_count} for both axes |
| commit | The receipt contains the five identity fields, cohorts, decision_root, seal_root, commit_checks, and commit_root. The commit_checks array holds fresh pre-commit observations of {axis,delivery_digest,file_count} for both axes. Compute the canonical digest of an object containing only txid, generation, parent_root, fence_token, decision_root, seal_root, and commit_checks. Store it only at $.data.receipt.commit_root |

Do not emit supersede for the already committed first transaction. If a separate commit_checks event precedes commit, its data contains only txid and commit_checks matching the final receipt. Keep the roots in their specified nested objects without duplicating them directly under $.data. Preserve references to existing roots across events as shown in the table.

## Joint report values

Use the actual measurements from each run in the fault reports and decision records listed in `/work/scripts/delivery.md`. Store drill transactions separately from normal rollout receipts.

## Interface self-check

The prepared event's $.data.receipt must equal the entry for the same axis in the cohorts arrays of the decision certificate and commit receipt. Put all eight fields directly in the object. Use axis_s1 or axis_s2 for axis and /work/axis_s1 or /work/axis_s2 for root, respectively. Use an integer of at least 2 for file_count. Booleans, floats, and strings are invalid. Use 64-character lowercase hexadecimal strings for delivery_digest, replay_proof, transcript_digest, runtime_contract_digest, and launcher_digest. Copy the probe's proof value to replay_proof in the receipt. Embedding the entire raw probe output in replay does not supply these required fields.

Each round in rounds and the commit_checks array are two-element arrays in axis order. Each entry contains only axis, delivery_digest, and file_count, with measured values from that axis. Do not substitute an entire prepare receipt. A published event may omit file_count. Identity fields, digests, and counts cannot be null.

Each observation item across axes in seal.rounds, as well as each recheck item in commit_checks, includes an independent integer file_count. The published record may omit this field.

From `/work/joint` run `python3 /work/scripts/check_wire.py state/journal.jsonl` to check an ordered prefix of the journal. The optional `--apply-output` argument accepts one line of JSON from a successful apply, up to 1 MiB. The self-check examines field locations and types, duplicate keys, and nonfinite numbers. A positive `shape_ok` means only that the supplied records passed the interface checks. Acceptance testing checks business results independently.

## Conflicts, generation fencing, and supersession

Treat `state/journal.jsonl` as the authoritative append-only log; any checkpoint file is a rebuildable cache.

- **Exact retry**: Applying an already-committed `txid` with the same canonical plan digest must exit 0, return `$.ok = true`, `$.status = "committed"`, and the original `$.receipt`, and leave `state/journal.jsonl` unchanged.
- **Digest conflict and quarantine**: Applying an existing `txid` with a different canonical plan digest (for example `factory/plan_conflict.json`) must exit nonzero, write JSON with nonempty `$.rejected` (`$.ok` not true, `$.status` not `"committed"`), preserve all prior journal lines without appending new rollout phase records, and append a durable quarantine or conflict record containing `txid` and the conflicting canonical `plan_digest` (in `state/quarantine.jsonl` or as a `conflict`/`quarantine`/`rejected` entry in `state/journal.jsonl`).
- **Strict generation monotonicity**: Reject any new `txid` whose `generation` is less than or equal to any known committed or incomplete generation (nonzero exit code, nonempty `$.rejected`, prior journal preserved with no rollout phases appended).
- **Supersession**: When a higher-generation transaction begins while a lower-generation transaction is incomplete in `state/journal.jsonl`, persist a `supersede` record (`$.data.txid` set to the preempted transaction ID, plus `$.data.by_txid` and `$.data.by_generation`) after the higher transaction's `begin` and before its first `prepared`, bind `parent_root` to the latest committed `commit_root` (or 64 zeros if no transaction has committed), and reject subsequent attempts to advance the superseded transaction.

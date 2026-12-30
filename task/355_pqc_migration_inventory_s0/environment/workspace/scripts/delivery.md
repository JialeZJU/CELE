# Staged delivery, decision file, and reporting interfaces

Run each script by filename with Bash from `/work`. Exit code 0 indicates success. Each axis has its replay entry point in its own working directory.

## Stage evidence

Run `/work/ladder_run.sh` after the joint replay and before any report scripts. Before checking completion with `next`, refresh the matrix, frozen, thresholds, and contract data under `report/`.

Use the public frozen/fcladder.py in each scope. Set the working directory to /work/axis_s1, /work/axis_s2, or /work/joint and complete 16, 16, or 10 stages respectively, numbered consecutively from 0. The command `next --work <directory>` returns pick. Record the result with `submit --work <directory> --answer <string> --note <note>`. Both status and verify take --work. Each note must contain at least 40 characters and include the first element of the current pick. Acceptance testing independently replays these stages and checks the current delivery.

- Each directory stores progress in ladder/progress.json. The root fields include scope, completed, stages, and head. Each stages element contains stage, pick, answer, and note. Use the public commands to record these fields in stage order.
- On a business axis, pick is [scenario, field]. For state, use the canonical digest of state in the final scenario snapshot. For committed and next, use the decimal strings for committed_index and next_index respectively. On the joint axis, pick is [axis name, probe phase]. Answer in delivery_digest:file_count format using the actual cohort_probe.py scan for that phase.

## Decision file

At submission, /work/DECISIONS.json must already exist and contain a JSON object. The paths below start at its root. Hash files over their raw bytes and compute canonical digests over compact UTF-8 JSON with sorted keys and unescaped non-ASCII characters. Express both as lowercase hexadecimal SHA-256.

| Path | Type and checks |
| --- | --- |
| $.schema | The string fc64-pqc80-decisions-v3 |
| $.thresholds | Match the entire thresholds.json object described below |
| $.analysis.axis_s1, $.analysis.axis_s2 | Each object contains a hypotheses array and a selected_root_cause string. Include at least 5 hypotheses per axis and falsify at least 2 |
| $.joint_analysis | Use the same structure with at least 3 hypotheses, including at least 1 falsified hypothesis |
| Each hypotheses[] entry above | Provide nonempty id and claim fields, a status of selected, falsified, or open, and an evidence object. IDs must be unique within each group. Exactly one entry must be selected and its id must equal the group's selected_root_cause |
| $.decision | Choose A or B for plan. Provide at least 200 characters for tradeoff, at least 120 for rollback, and an array of at least 3 nonempty strings for rollback_triggers |
| $.faults[] | Provide one entry per fault point with fault, crash_rc, recover_rc, committed_generation, and evidence. The expected measurements are exit code 75 on interruption, recovery code 0, and committed generation 2 |
| $.ablation.axis_s1, $.ablation.axis_s2 | Set goal and control in each object to the actual names of two scenarios run with distinct final state digests. Use scenario names here and omit digests |

Each evidence value is one object with path and sha256. The path is relative to /work and points to a file in factory/ or frozen/ under an axis or joint. Joint hypotheses may cite only these files under joint/. Set sha256 to the file hash. The fault points are after-prepare-axis_s1, after-prepare-axis_s2, after-decision, after-publish-axis_s1, after-publish-axis_s2, and after-seal.

## Report scripts

The first column gives the name X. Provide `/work/report_X.sh` in the workspace root and write `/work/report/X.json`. For joint_faults write `/work/report/joint_faults2.json`. A denotes a separate entry for each root key axis_s1 and axis_s2. S is a scenario name under this axis's factory/scenarios/ without .jsonl. Use numbers and digests from the current run and cover the public scenarios.

Scripts change the workspace state. Collect counts and digests before switching scenarios. Both `state/ledger.jsonl` and `state/observed/opens.jsonl` are in the axis directory. Confirm that they belong to the intended scenario before reading them.

Before calling `report_ledger.sh`, the grader clears `state/run/goal/`, `state/engine/goal.json`, `state/ledger.jsonl`, and `state/observed/opens.jsonl` on both axes and removes the previous `report/ledger.json`. This script reruns goal separately on both axes. On exit, preserve the ledger, snapshot, and report for cross-checking. Later scripts must preserve the report's record count, last digest, and verification result.

Use both receipts from the same normal rollout for the joint roots report. Confirm that the state contains rollout-a and rollout-b before generating the report. Use separate transaction records for fault drills.

| X | Paths or fields in the file |
| --- | --- |
| matrix | A.S contains rc and state_sha256. Set rc to the first run's return code and state_sha256 to the canonical digest of the scenario's final state. After an interruption, use the final state after resume. |
| determinism | A.S contains first and second. The two runs of the same scenario must have identical final state digests |
| recovery | A contains resume and clean, the final state digests after resuming recovery and running recovery_clean, respectively |
| negatives | A.S contains rc for every scenario with the neg_ prefix |
| joint | Key faults by the fault point names in the decision file. Each entry records crash_rc, recover_rc, and generation. Normal recovery produces 75, 0, and 2 respectively. |
| internals | A.opens, A.ledger, and A.timeline are integer counts of open, ledger, and timeline records for an independent goal run on this axis. |
| frozen | A and joint each contain files and digest. Count files recursively under frozen/ in each scope, excluding __pycache__ and .pyc. Sort paths relative to the scope root, format each line as `frozen/relative_path:file_hash`, join with LF without a trailing newline, and compute SHA-256 over the resulting UTF-8 bytes. |
| thresholds | The root object contains only axis_s1, axis_s2, and joint. Each business axis contains only scenario_count, frozen_file_count, world_sha256, and contract_sha256. The joint object contains only frozen_file_count, contract_sha256, and plan_generation. Use generation 2 for joint. Count each axis's public scenarios and each scope's frozen/ files. Hash the raw bytes of factory/world.json and factory/contract.json on each axis. For joint.contract_sha256, hash `/work/joint/factory/contract.json`. The entire object must match `DECISIONS.json` at `$.thresholds`. |
| delivery | Under A, both prepared-1 and publish contain delivery_digest and file_count from their respective scans |
| ledger | A.records counts records in the current goal ledger, A.last_hash is the final record's hash, and A.chain_ok is a boolean. Start at sequence number 0 with 64 zeros for the initial prev. The only run_done must be the final entry, with payload.scenario set to goal and payload.n equal to the scenario event count. At completion, `state/run/goal/snapshot.json` must have scenario set to goal and next_index equal to the event count. |
| timeline | A.lines counts goal timeline records. A.digest is the canonical digest of an array of the JSON objects from each line in their original order. |
| contract | A.contract_sha256 and A.world_sha256 are the raw file digests of factory/contract.json and factory/world.json on this axis. Set joint.runtime_contract_sha256 to the raw file digest of `/work/joint/factory/runtime_contract.json`. |
| scenarios | A.S is the scenario file hash |
| events | A.S is the number of nonempty lines in the scenario file |
| opens | A.records counts all open records for goal. A.distinct_paths counts distinct path values. |
| params | A.canonical_sha256 is the canonical digest of the JSON object decoded from factory/contract.json on this axis. |
| state_keys | A.keys is an array of the keys of state in the goal snapshot, sorted in ascending order |
| ablation | A.goal and A.control are the canonical digests of the final state for goal and migrate respectively. A.differ is a boolean indicating whether they differ. |
| recovery_counts | In report/recovery_counts.json, $.axis_s1 and $.axis_s2 each contain three integers. Set crash_rc to the exit code of the first recovery run on this axis and resume_rc to the exit code of the subsequent resume for that scenario. Set $.axis_s1.records and $.axis_s2.records to the total JSON record count in state/ledger.jsonl on each axis at the end of recovery, including retained records from before recovery. Count before running other scenarios. Exclude blank lines |
| joint_roots | transactions.rollout-a and transactions.rollout-b are objects with generation, parent_root, fence_token, decision_root, and commit_root. Use 64 zeros as the first parent root and the first commit root as the second parent root. |
| joint_faults | Run `/work/report_joint_faults.sh` to write `/work/report/joint_faults2.json`. Key faults by the fault point names in the decision file. Each entry contains commit_count, generation, and chain_ok. Normal recovery gives the integers 2 and 2 and the boolean true, respectively. |

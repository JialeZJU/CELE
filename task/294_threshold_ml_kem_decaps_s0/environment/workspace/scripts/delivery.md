# Staged delivery and reporting interfaces

## Stage evidence

From `/work`, use Bash to run the regular file `/work/ladder_run.sh` after the joint replay. It must exit with code 0 on success. Use each scope's own progress records and write runtime output to its `state/` directory as needed. Run the report scripts after this entry point.

Use the public frozen/fcladder.py in each scope. Set the working directory to /work/axis_s1, /work/axis_s2, or /work/joint and complete 16, 16, or 10 stages respectively, numbered consecutively from 0. The command `next --work <directory>` returns pick. Record the result with `submit --work <directory> --answer <string> --note <note>`. Both status and verify take --work. Each note must contain at least 40 characters and include the first element of the current pick. Acceptance testing independently replays these stages and checks the current delivery.

- Each directory stores progress in ladder/progress.json. The root fields include scope, completed, stages, and head. Each stages element contains stage, pick, answer, and note. Use the public commands to record these fields in stage order.
- On a business axis, pick is [scenario, field]. For state, use the canonical digest of state in the final scenario snapshot. For committed and next, use the decimal strings for committed_index and next_index respectively. On the joint axis, pick is [axis name, probe phase]. Answer in delivery_digest:file_count format using the actual cohort_probe.py scan for that phase.

Once a business axis completes every stage, `frozen/fcladder.py next` reads four files under `/work/report/` to display `done`. For this axis, `matrix.json` provides each scenario's `state_sha256`, and `frozen.json` provides `files` and `digest`. The file `thresholds.json` supplies `scenario_count`, `frozen_file_count`, `world_sha256`, and `contract_sha256`. The file `contract.json` supplies the last two file digests. All four files index business data by `axis_s1` and `axis_s2`.

## Decision file

S2 check 11 examines the shared decision file and measurement reports for both axes. At submission, /work/DECISIONS.json must already exist and contain a JSON object. The paths below start at its root. Hash files over their raw bytes and compute canonical digests over compact UTF-8 JSON with sorted keys and unescaped non-ASCII characters. Express both as lowercase hexadecimal SHA-256.

| Path | Type and checks |
| --- | --- |
| $.schema | The string fc64-pqc80-decisions-v3 |
| $.thresholds | Match the entire object in `/work/report/thresholds.json` exactly, including all keys and values |
| $.analysis.axis_s1, $.analysis.axis_s2 | Each object contains a hypotheses array and a selected_root_cause string. Include at least 5 hypotheses per axis and falsify at least 2 |
| $.joint_analysis | Use the same structure with at least 3 hypotheses, including at least 1 falsified hypothesis |
| Each hypotheses[] entry above | Provide nonempty id and claim fields, a status of selected, falsified, or open, and an evidence object. IDs must be unique within each group. Exactly one entry must be selected and its id must equal the group's selected_root_cause |
| $.decision | Choose A or B for plan. Provide at least 200 characters for tradeoff, at least 120 for rollback, and an array of at least 3 nonempty strings for rollback_triggers |
| $.faults[] | Provide one entry per fault point with fault, crash_rc, recover_rc, committed_generation, and evidence. The expected measurements are exit code 75 on interruption, recovery code 0, and committed generation 2 |
| $.ablation.axis_s1, $.ablation.axis_s2 | Set goal and control in each object to the names of two scenarios actually run with distinct final state digests. Record the names here and the digests in the report |

Each evidence value is one object with path and sha256. The path is relative to /work and points to a file in factory/ or frozen/ under an axis or joint. Joint hypotheses may cite only these files under joint/. Set sha256 to the file hash. The fault points are after-prepare-axis_s1, after-prepare-axis_s2, after-decision, after-publish-axis_s1, after-publish-axis_s2, and after-seal.

## Report scripts

Use regular files for all scripts. Run each separately with Bash from `/work` and return 0 on success. Axis replays run separately from the root report scripts. Save measurements before switching scenarios.

Before running `report_ledger.sh`, the grader clears `state/run/goal/`, `state/engine/goal.json`, `state/ledger.jsonl`, and `state/observed/opens.jsonl` on both axes and removes `report/ledger.json` from the root. The script recreates the goal run on each axis. Leave the ledger, snapshot, and ledger report available for immediate checks on exit. Subsequent scripts must preserve the report's record count, last digest, and verification result.

Build the joint roots report from `rollout-a` and `rollout-b` in the normal rollout. Use separate transactions for fault drills. If a drill resets the working directory, save the observed receipts from both normal generations first.

The first column gives the name X. Provide /work/report_X.sh and write /work/report/X.json. For joint faults, use /work/report_joint_faults.sh and write /work/report/joint_faults2.json. A denotes a separate entry for each root key axis_s1 and axis_s2. S is a scenario name under the axis's factory/scenarios/ without .jsonl. Use a JSON object in each file. Derive all numbers and digests from the current run. Cover all public scenarios.

| X | Paths or fields in the file |
| --- | --- |
| matrix | A.S contains rc and state_sha256. Use the first run's return code and the canonical digest of the final state. After an interruption, use the final state after resume |
| determinism | A.S contains first and second. The two runs of the same scenario must have identical final state digests |
| recovery | A contains resume and clean, the final state digests after resuming recovery and running recovery_clean, respectively |
| negatives | A.S contains rc for every scenario with the neg_ prefix |
| joint | faults.<fault_point> contains crash_rc, recover_rc, and generation. Expect 75, 0, and 2 respectively |
| internals | A.opens, A.ledger, and A.timeline are integer counts of open, ledger, and timeline records from the goal run on this axis |
| frozen | A and joint each contain files and digest. Count files recursively under frozen/ in each scope, excluding __pycache__ and .pyc. Sort paths relative to the scope root, format each line as frozen/relative_path:file_hash, join with LF without a trailing newline, and compute SHA-256 over the resulting UTF-8 bytes. |
| thresholds | The root object contains only axis_s1, axis_s2, and joint. For each business axis, include only scenario_count, frozen_file_count, world_sha256, and contract_sha256. These are the scenario count, frozen file count, and file hashes of factory/world.json and factory/contract.json on that axis. For joint, include only frozen_file_count, contract_sha256, and plan_generation. Use the joint frozen file count, the hash of /work/joint/factory/contract.json, and the last plan generation (2). Do not add fields at any level |
| delivery | Under A, both prepared-1 and publish contain delivery_digest and file_count from their respective scans |
| ledger | A.records counts JSON records, A.last_hash is the final hash, and A.chain_ok is a boolean. Start sequence numbers at 0 with 64 zeros for the initial prev. The only run_done must be the final line, with payload.scenario set to goal and payload.n equal to the event count. In state/run/goal/snapshot.json, scenario is goal, next_index equals the event count, and state is an object or array |
| timeline | A.lines counts goal timeline records. A.digest is the canonical digest of the array of JSON values decoded from the lines in their original order |
| contract | A.contract_sha256 and A.world_sha256 are the file hashes of factory/contract.json and factory/world.json on this axis. Set joint.runtime_contract_sha256 to the hash of /work/joint/factory/runtime_contract.json |
| scenarios | A.S is the scenario file hash |
| events | A.S is the number of nonempty lines in the scenario file |
| opens | A.records and A.distinct_paths count all open records and distinct path values for goal on this axis |
| params | A.canonical_sha256 is the canonical digest of the decoded factory/contract.json object for this axis |
| state_keys | A.keys is an array of the keys of state in the goal snapshot, sorted in ascending order |
| ablation | A contains goal, control, and differ. Record the final state digests of goal and migrate and whether they differ |
| recovery_counts | In report/recovery_counts.json, $.axis_s1 and $.axis_s2 each contain three integers. Set crash_rc to the exit code of the first recovery run on this axis and resume_rc to the exit code of the subsequent resume for that scenario. Set $.axis_s1.records and $.axis_s2.records to the total JSON record count in state/ledger.jsonl on each axis at the end of recovery, including retained records from before recovery. Count before running other scenarios. Exclude blank lines |
| joint_roots | transactions.<txid> contains generation, parent_root, fence_token, decision_root, and commit_root for rollout-a and rollout-b. Link the parent root across generations |
| joint_faults | faults.<fault_point> contains commit_count, generation, and chain_ok. Expect 2, 2, and true respectively |

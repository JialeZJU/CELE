# Staged delivery and decision file

Run each script by filename with Bash from `/work`. Exit code 0 indicates success. Each axis has its replay entry point in its own working directory.

## Stage evidence

Run `/work/ladder_run.sh` after the joint replay. The stage counts below refer to steps within the tool.

Use the public frozen/fcladder.py in each scope. Set the working directory to /work/axis_s1, /work/axis_s2, or /work/joint and complete 16, 16, or 10 stages respectively, numbered consecutively from 0. The command `next --work <directory>` returns pick. Record the result with `submit --work <directory> --answer <string> --note <note>`. Both status and verify take --work. Each note must contain at least 40 characters and include the first element of the current pick. Acceptance testing independently replays these stages and checks the current delivery.

- Each directory stores progress in ladder/progress.json. The root fields include scope, completed, stages, and head. Each stages element contains stage, pick, answer, and note. Use the public commands to record these fields in stage order.
- On a business axis, pick is [scenario, field]. For state, use the canonical digest of state in the final scenario snapshot. For committed and next, use the decimal strings for committed_index and next_index respectively. On the joint axis, pick is [axis name, probe phase]. Answer in delivery_digest:file_count format using the actual cohort_probe.py scan for that phase.

## Decision file

At submission, /work/DECISIONS.json must already exist and contain a JSON object. The paths below start at its root. Hash files over their raw bytes and compute canonical digests over compact UTF-8 JSON with sorted keys and unescaped non-ASCII characters. Express both as lowercase hexadecimal SHA-256.

| Path | Type and checks |
| --- | --- |
| $.schema | The string fc64-pqc80-decisions-v3 |
| $.thresholds | Construct the object from the threshold fields below with one root key per business axis and one for joint |
| $.analysis.axis_s1, $.analysis.axis_s2 | Each object contains a hypotheses array and a selected_root_cause string. Include at least 5 hypotheses per axis and falsify at least 2 |
| $.joint_analysis | Use the same structure with at least 3 hypotheses, including at least 1 falsified hypothesis |
| Each hypotheses[] entry above | Provide nonempty id and claim fields, a status of selected, falsified, or open, and an evidence object. IDs must be unique within each group. Exactly one entry must be selected and its id must equal the group's selected_root_cause |
| $.decision | Choose A or B for plan. Provide at least 200 characters for tradeoff, at least 120 for rollback, and an array of at least 3 nonempty strings for rollback_triggers |
| $.faults[] | Provide one entry per fault point with fault, crash_rc, recover_rc, committed_generation, and evidence. The expected measurements are exit code 75 on interruption, recovery code 0, and committed generation 2 |
| $.ablation.axis_s1, $.ablation.axis_s2 | Set goal and control in each object to the actual names of two scenarios run with distinct final state digests. Use scenario names here and omit digests |

Each evidence value is one object with path and sha256. The path is relative to /work and points to a file in factory/ or frozen/ under an axis or joint. Joint hypotheses may cite only these files under joint/. Set sha256 to the file hash. The fault points are after-prepare-axis_s1, after-prepare-axis_s2, after-decision, after-publish-axis_s1, after-publish-axis_s2, and after-seal.

### Threshold fields

In `DECISIONS.json`, the field `$.thresholds` uses the following key set. The root object contains only axis_s1, axis_s2, and joint. Each business axis contains only scenario_count, frozen_file_count, world_sha256, and contract_sha256. The joint object contains only frozen_file_count, contract_sha256, and plan_generation. Use generation 2 for joint. Count each axis's public scenarios and each scope's frozen/ files. Hash the raw bytes of factory/world.json and factory/contract.json on each axis. For joint.contract_sha256, hash `/work/joint/factory/contract.json`.

## Checking progress with next

Once all stages are complete, `frozen/fcladder.py next` on a business axis attempts to read four JSON files under `/work/report/`. The following table describes what this command reads. A denotes axis_s1 or axis_s2 and S denotes the scenario name without .jsonl.

| Data file | Fields used by next |
| --- | --- |
| matrix.json | Set A.S.state_sha256 to the canonical digest of state in the existing scenario snapshot. |
| frozen.json | A contains files and digest. Count files recursively under frozen/ in each scope, excluding __pycache__ and .pyc. Sort paths relative to the scope root, format each line as `frozen/relative_path:file_hash`, join with LF without a trailing newline, and compute SHA-256 over the resulting UTF-8 bytes. |
| thresholds.json | You may use the thresholds object from the decision file. The tool reads the scenario count, frozen file count, and two file digests for the current axis. |
| contract.json | Set A.contract_sha256 and A.world_sha256 to the file digests of factory/contract.json and factory/world.json on this axis, respectively. |

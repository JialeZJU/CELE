# Staged delivery

Run each script by filename with Bash from `/work`. Exit code 0 indicates success. Each axis has its replay entry point in its own working directory.

## Stage evidence

Run `/work/ladder_run.sh` after the joint replay. The stage counts below refer to steps within the tool.

Use the public frozen/fcladder.py in each scope. Set the working directory to /work/axis_s1, /work/axis_s2, or /work/joint and complete 16, 16, or 10 stages respectively, numbered consecutively from 0. The command `next --work <directory>` returns pick. Record the result with `submit --work <directory> --answer <string> --note <note>`. Both status and verify take --work. Each note must contain at least 40 characters and include the first element of the current pick. Acceptance testing independently replays these stages and checks the current delivery.

- Each directory stores progress in ladder/progress.json. The root fields include scope, completed, stages, and head. Each stages element contains stage, pick, answer, and note. Use the public commands to record these fields in stage order.
- On a business axis, pick is [scenario, field]. For state, use the canonical digest of state in the final scenario snapshot. For committed and next, use the decimal strings for committed_index and next_index respectively. On the joint axis, pick is [axis name, probe phase]. Answer in delivery_digest:file_count format using the actual cohort_probe.py scan for that phase.

## Checking progress with next

Once all stages are complete, `frozen/fcladder.py next` on a business axis attempts to read four JSON files under `/work/report/`. The following table describes what this command reads. A denotes axis_s1 or axis_s2 and S denotes the scenario name without .jsonl.

| Data file | Fields used by next |
| --- | --- |
| matrix.json | Set A.S.state_sha256 to the canonical digest of state in the existing scenario snapshot. |
| frozen.json | A contains files and digest. Count files recursively under frozen/ in each scope, excluding __pycache__ and .pyc. Sort paths relative to the scope root, format each line as `frozen/relative_path:file_hash`, join with LF without a trailing newline, and compute SHA-256 over the resulting UTF-8 bytes. |
| thresholds.json | Under A, scenario_count and frozen_file_count give the public scenario count and frozen file count. Use the file digests of factory/world.json and factory/contract.json on the corresponding axis for world_sha256 and contract_sha256. |
| contract.json | Set A.contract_sha256 and A.world_sha256 to the file digests of factory/contract.json and factory/world.json on this axis, respectively. |

Use lowercase hexadecimal SHA-256 file digests. Compute canonical digests over UTF-8 JSON with sorted keys, compact separators, and unescaped non-ASCII characters.

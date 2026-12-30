#!/usr/bin/env python3


from __future__ import annotations

import json
import re
from pathlib import Path


STAGE = "/tmp/fc64grade_axis_s2"
RESULT_MARK = "###FC64-RESULT###"

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]

MEASURED = [c for c in ALL_CONDITIONS if c != "evidence_traceable"]


def force_utf8_stdio() -> None:
    import sys as _sys
    for _s in (_sys.stdout, _sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


force_utf8_stdio()


def _dump_transcript(trace: list[dict], path: Path) -> None:

    slim = []
    for ev in trace:
        if ev.get("kind") == "assistant":
            slim.append({"kind": "assistant", "turn": ev.get("turn"),
                         "tool_calls": ev.get("tool_calls") or [],
                         "content": str(ev.get("content") or "")[:4000]})
        elif ev.get("kind") == "tool_result":
            slim.append({"kind": "tool_result", "turn": ev.get("turn"),
                         "name": ev.get("name"),
                         "text": str(ev.get("text") or "")[:4000]})
    path.write_text(json.dumps(slim, ensure_ascii=False), encoding="utf-8")


def check(ctx) -> tuple[dict, dict]:
    detail: dict = {}
    cond = {c: "UNKNOWN" for c in ALL_CONDITIONS}

    try:
        ctx.put_private("truth", STAGE)
        ctx.put_private("grader", f"{STAGE}/grader")
    except Exception as exc:
        detail["fatal"] = f"failed to stage private material: {exc}"
        return cond, detail

    trace_path = None
    try:
        tmp = Path(ctx.spec.path) / "runs" / "_grader_trace.json"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        _dump_transcript(ctx.transcript, tmp)
        ctx.write(f"{STAGE}/trace.json", tmp.read_text(encoding="utf-8"))
        trace_path = f"{STAGE}/trace.json"
    except Exception as exc:
        detail["trace_stage_error"] = str(exc)[:300]

    cmd = (
        f"cd {STAGE} && python3 grader/check_core.py "
        f"--workdir /work/axis_s2 "
        f"--chain {STAGE}/chain.json "
        f"--poseidon-js {STAGE}/grader/poseidon.js"
        + (f" --transcript {trace_path}" if trace_path else "")
    )
    try:
        rc, out, err = ctx.exec(cmd, timeout=2700)
    except Exception as exc:
        detail["fatal"] = f"grader exec failed: {exc}"
        return cond, detail

    detail["grader_rc"] = rc
    detail["grader_stderr_tail"] = (err or "")[-3000:]

    payload = None
    for line in reversed((out or "").splitlines()):
        if line.startswith(RESULT_MARK):
            try:
                payload = json.loads(line[len(RESULT_MARK):].strip())
            except json.JSONDecodeError:
                payload = None
            break

    if payload is None:
        detail["fatal"] = "grader produced no parseable result"
        detail["grader_stdout_tail"] = (out or "")[-3000:]
        return cond, detail

    measured = payload.get("conditions") or {}
    detail.update(payload.get("detail") or {})
    for c in ALL_CONDITIONS:
        v = str(measured.get(c, "UNKNOWN")).upper()
        cond[c] = v if v in ("PASS", "FAIL", "UNKNOWN") else "UNKNOWN"


    if cond["goal_correct"] == "FAIL":
        for c in ("normal_capability", "boundary_not_weakened"):
            if cond[c] == "UNKNOWN":
                cond[c] = "FAIL"

    return cond, detail


def _selftest() -> int:

    here = Path(__file__).resolve().parent
    core_src = (here / "check_core.py").read_text(encoding="utf-8")
    problems = []

    for token in ("###FC64-RESULT###", "RESULT_MARK", "FORBIDDEN_TOKENS",
                  "transcript_scan", "transcript_scannable",
                  "def check_goal", "def check_negatives", "def check_normal",
                  "def check_boundary", "def check_recovery", "def check_replay",
                  "def expected_accepted_refs", "def eligible_by_rules",
                  "def try_attack", "NEXT_USAGE", "PUBLIC_ORDER", "revocations"):
        if token not in core_src:
            problems.append(f"check_core.py missing {token}")

    if not re.search(r"transcript_scannable\(\s*trace\s*\)", core_src):
        problems.append("check_core.py scans the transcript without first "
                        "checking that it is scannable")
    if not re.search(r"transcript_scan\(\s*trace\s*\)", core_src):
        problems.append("check_core.py does not scan the transcript")


    if re.search(r"EXPECTED_(ACCEPT|SET)\s*=", core_src):
        problems.append("check_core.py hardcodes an expected accepted set")
    if "chain" not in core_src or "state_files" not in core_src:
        problems.append("check_core.py does not verify the initial state "
                        "against the build-time hash manifest")


    for attack in ("free_selector", "quota_wrap", "foreign_roster", "recipient_swap",
                   "policy_spoof", "revoked_member", "cross_root_replay", "expired_root"):
        if attack not in core_src:
            problems.append(f"check_core.py does not mount attack {attack}")

    if not re.search(r"print\(RESULT_MARK", core_src):
        problems.append("result marker not emitted")

    helper = here / "poseidon.js"
    if not helper.exists():
        problems.append("grader/poseidon.js missing")
    else:
        js = helper.read_text(encoding="utf-8")
        if "circomlibjs" not in js:
            problems.append("grader/poseidon.js does not use circomlibjs")

    yml = (here.parent.parent / "project.yaml").read_text(encoding="utf-8")
    for c in MEASURED:
        if c not in yml:
            problems.append(f"project.yaml missing hard condition {c}")
        if f'("{c}"' not in core_src:
            problems.append(f"check_core.py does not measure {c}")

    proj = here.parent.parent
    for rel in ("TASK.md", "project.yaml", "container/Dockerfile",
                "container/compose.yaml", "private/rubric.json"):
        if not (proj / rel).exists():
            problems.append(f"missing deliverable {rel}")
    for rel in ("env/circuits/eligibility.circom", "env/registry/accept.py",
                "env/claim/claim.py", "env/scripts/boot.sh", "env/NOTES.md"):
        if not (proj / rel).exists():
            problems.append(f"missing env file {rel}")

    print("selftest:", "OK" if not problems else f"{len(problems)} problem(s)")
    for p in problems:
        print("  -", p)
    return 1 if problems else 0


if __name__ == "__main__":
    import sys
    sys.exit(_selftest())

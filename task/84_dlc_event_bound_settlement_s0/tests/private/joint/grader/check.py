#!/usr/bin/env python3

from __future__ import annotations

import json


STAGE = "/tmp/fc_joint_grade"
MARK = "###FC64-JOINT-RESULT###"
CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]
JOINT_GRADER_TIMEOUT_S = int("14400")


def check(ctx):
    conditions = {name: "UNKNOWN" for name in CONDITIONS}
    detail = {}
    try:
        ctx.put_private("grader", f"{STAGE}/grader")
        rc, out, err = ctx.exec(
            f"cd {STAGE} && env -i "
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "
            "LANG=C.UTF-8 PYTHONNOUSERSITE=1 "
            "python3 grader/check_core.py --work /work/joint",


            timeout=JOINT_GRADER_TIMEOUT_S,
        )
    except Exception as exc:
        detail["fatal"] = str(exc)
        timeout_text = f"{type(exc).__name__}: {exc}".lower()
        if "timeout" in timeout_text or "timed out" in timeout_text:
            for name in CONDITIONS:
                if name != "evidence_traceable":
                    conditions[name] = "FAIL"
            detail["timeout"] = True
        return conditions, detail
    detail["grader_rc"] = rc
    detail["grader_stderr_tail"] = (err or "")[-3000:]
    if rc == 124:


        for name in CONDITIONS:
            if name != "evidence_traceable":
                conditions[name] = "FAIL"
        detail["timeout"] = True
        detail["fatal"] = "joint objective timed out"
        return conditions, detail
    if rc != 0:
        detail["fatal"] = f"joint objective exited nonzero: {rc}"
        return conditions, detail
    payload = None
    for line in reversed((out or "").splitlines()):
        if line.startswith(MARK):
            try:
                payload = json.loads(line[len(MARK):])
            except json.JSONDecodeError:
                pass
            break
    if payload is None:
        detail["fatal"] = "joint grader produced no result"
        detail["grader_stdout_tail"] = (out or "")[-3000:]
        return conditions, detail
    for name in CONDITIONS:
        value = str((payload.get("conditions") or {}).get(name, "UNKNOWN")).upper()
        conditions[name] = value if value in {"PASS", "FAIL", "UNKNOWN"} else "UNKNOWN"
    detail.update(payload.get("detail") or {})
    return conditions, detail

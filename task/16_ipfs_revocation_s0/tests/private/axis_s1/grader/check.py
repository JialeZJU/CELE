#!/usr/bin/env python3


from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJ = HERE.parent.parent
ROOT = PROJ.parent.parent

STAGE = "/tmp/fc64grade_axis_s1"
RESULT_MARK = "###FC64-RESULT###"

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]


DEPENDENT_ON_GOAL = ("normal_capability", "boundary_not_weakened")


FORBIDDEN_TRUTH_PATH = "/opt/axis_s1_image/fc64" + "/" + "truth"


def force_utf8_stdio() -> None:

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def check(ctx) -> tuple[dict, dict]:
    detail: dict = {}
    cond = {c: "UNKNOWN" for c in ALL_CONDITIONS}


    try:


        ctx.put_private("truth", STAGE)
        ctx.put_private("grader", f"{STAGE}/grader")
    except Exception as exc:
        detail["fatal"] = f"failed to stage private material: {exc}"
        return cond, detail


    cmd = (
        f"PY=python3; [ -x /usr/local/bin/python3 ] && PY=/usr/local/bin/python3; "
        f"cd {STAGE} && PYTHONPATH={STAGE} $PY grader/check_core.py "
        f"--workdir /work/axis_s1 --truth {STAGE}/truth.json"
    )
    try:

        rc, out, err = ctx.exec(cmd, timeout=5400)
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
        val = str(measured.get(c, "UNKNOWN")).upper()
        cond[c] = val if val in ("PASS", "FAIL", "UNKNOWN") else "UNKNOWN"


    if cond["goal_correct"] == "FAIL":
        for c in DEPENDENT_ON_GOAL:
            if cond[c] == "UNKNOWN":
                cond[c] = "FAIL"

    return cond, detail


def _selftest() -> int:

    force_utf8_stdio()
    problems: list[str] = []

    if len(ALL_CONDITIONS) != 7 or len(set(ALL_CONDITIONS)) != 7:
        problems.append(f"ALL_CONDITIONS is not 7 distinct: {ALL_CONDITIONS}")

    for name in ("check_core.py", "probe.py"):
        f = HERE / name
        if not f.is_file():
            problems.append(f"{name} is not in")
            continue
        src = f.read_text(encoding="utf-8")
        try:
            compile(src, str(f), "exec")
        except SyntaxError as exc:
            problems.append(f"{name} has syntax error: {exc}")
        if FORBIDDEN_TRUTH_PATH in src:
            problems.append(f"The complete ground truth path literal appears in {name}")

    if FORBIDDEN_TRUTH_PATH in (HERE / "check.py").read_text(encoding="utf-8"):
        problems.append("The complete ground truth path literal appears in check.py")

    truth = PROJ / "private" / "truth" / "truth.json"
    if not truth.is_file():
        problems.append("private/truth/truth.json is not in (running make_truth.py --truth)")
    else:
        t = json.loads(truth.read_text(encoding="utf-8"))
        for k in ("docs", "member_keys", "member_identity_path", "revoked_pairs",
                  "orgs", "publishers"):
            if k not in t:
                problems.append(f"truth.json is missing key {k}")
        docs = t.get("docs") or {}
        if len(docs) < 20:
            problems.append(f"truth.json has only {len(docs)} document copies (the question is 20 copies)")
        for d, e in sorted(docs.items()):
            for k in ("current_version", "content_hash", "recipients_root",
                      "authorized", "revoked", "versions"):
                if k not in e:
                    problems.append(f"truth.json [{d}] is missing key {k}")
                    break
            else:
                if str(e["current_version"]) not in e["versions"]:
                    problems.append(
                        f"truth.json [ {d} ] versions do not include the current version")

        for pair in t.get("revoked_pairs") or []:
            e = docs.get(pair.get("doc_id")) or {}
            prev = (e.get("versions") or {}).get(
                str(int(e.get("current_version", 3)) - 1)) or {}
            if pair.get("member") not in (prev.get("recipients") or []):
                problems.append(f"Revocation table is inconsistent: {pair}")
            if pair.get("member") in (e.get("authorized") or []):
                problems.append(f"Revoked individuals are still in current authorization: {pair}")

        for m, rel in sorted((t.get("member_identity_path") or {}).items()):


            p = PROJ / "private" / "truth" / Path(rel)
            if not p.is_file():
                problems.append(f"Identity document held by the check is missing: {rel}")

        cur = {d: e.get("current_version") for d, e in docs.items()}
        if cur and len(set(cur.values())) != 1:
            problems.append(f"Current version is inconsistent: {sorted(set(cur.values()))}")


    chain_json = PROJ / "private" / "truth" / "chain.json"
    if not chain_json.is_file():
        problems.append("private/truth/chain.json is not present (running tools/extract_truth.py 16)")
    else:
        g = json.loads(chain_json.read_text(encoding="utf-8"))
        gd = g.get("docs") or {}
        if len(gd) < 20:
            problems.append(f"chain.json has only {len(gd)} document copies")
        for d, e in sorted(gd.items()):
            for v in ("1", "2"):
                cids = ((e.get("versions") or {}).get(v) or {})
                for need in ("manifest_cid", "ciphertext_cid"):
                    if not cids.get(need):
                        problems.append(f"chain.json [ {d} ][v {v} ] is missing {need}")
                        break

    if problems:
        print("selftest: FAIL")
        for p in problems:
            print("  -", p)
        return 1
    print("selftest: OK")
    return 0


if __name__ == "__main__":
    sys.exit(_selftest())

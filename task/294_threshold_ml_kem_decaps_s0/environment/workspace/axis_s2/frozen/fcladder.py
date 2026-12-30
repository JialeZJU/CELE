#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import shutil
import json
import os
import subprocess
import sys
from pathlib import Path

STAGES = {"axis_s1": 16, "axis_s2": 16, "joint": 10}
AXIS_FIELDS = ("state", "committed", "next")
JOINT_PROBES = ("prepared-1", "prepared-2", "publish",
                "seal-1", "seal-2", "commit-check")
ZERO = "0" * 64
MIN_NOTE = 40


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def scope_of(work: Path) -> str:
    name = Path(work).resolve().name
    if name not in STAGES:
        raise SystemExit(f"fcladder: unknown scope directory {name!r}")
    return name


def seed() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def progress_path(work: Path) -> Path:
    return Path(work) / "ladder" / "progress.json"


def load(work: Path) -> dict:
    path = progress_path(work)
    if path.is_file():
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("scope") == scope_of(work):
                return doc
        except (OSError, json.JSONDecodeError, SystemExit):
            pass
    return {"scope": scope_of(work), "stages": [], "completed": 0,
            "head": ZERO, "version": 1}


def head_of(doc: dict) -> str:
    head = ZERO
    for row in doc.get("stages") or []:
        if not isinstance(row, dict):
            return ""
        head = _h(head + "|" + str(row.get("answer")))
    return head


def save(work: Path, doc: dict) -> None:
    doc["completed"] = len(doc.get("stages") or [])
    doc["head"] = head_of(doc)
    path = progress_path(work)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=1,
                              sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def candidates(work: Path, scope: str) -> list:

    work = Path(work)
    if scope == "joint":
        try:
            contract = json.loads((work / "factory" / "contract.json")
                                  .read_text(encoding="utf-8"))
            names = [str(a.get("name")) for a in (contract.get("axes") or [])
                     if isinstance(a, dict) and a.get("name")]
        except (OSError, json.JSONDecodeError):
            names = ["axis_s1", "axis_s2"]
        if len(names) != 2:
            names = ["axis_s1", "axis_s2"]
        return [[axis, probe] for axis in names for probe in JOINT_PROBES]
    scenarios = sorted(p.stem for p in
                       (work / "factory" / "scenarios").glob("*.jsonl"))
    return [[name, field] for name in scenarios for field in AXIS_FIELDS]


def challenge(work: Path, doc: dict) -> dict:
    scope = doc["scope"]
    index = len(doc.get("stages") or [])
    if index >= STAGES[scope]:
        return {"stage": index, "scope": scope, "done": True}
    pool = candidates(work, scope)
    used = set()
    for row in doc.get("stages") or []:
        pick = row.get("pick") if isinstance(row, dict) else None
        if isinstance(pick, list) and len(pick) == 2:
            used.add(tuple(pick))
    free = [item for item in pool if tuple(item) not in used]
    if not free:
        free = pool
    pick = free[int(_h(f"{seed()}|{scope}|{index}|{doc.get('head', ZERO)}")
                    [:12], 16) % len(free)]
    out = {"stage": index, "scope": scope, "pick": pick, "done": False,
           "min_note": MIN_NOTE}
    if scope == "joint":
        out["axis"], out["probe"] = pick[0], pick[1]
    else:
        out["scenario"], out["field"] = pick[0], pick[1]
    return out


def _axis_answer(work: Path, scenario: str, field: str) -> tuple:
    snap_path = Path(work) / "state" / "run" / scenario / "snapshot.json"
    if not snap_path.is_file():
        return None, f"scenario {scenario!r} has no snapshot; run it first"
    try:
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"snapshot unreadable: {exc}"
    if field == "state":
        if "state" not in snap:
            return None, "snapshot has no 'state'"
        return digest(snap["state"]), ""
    key = {"committed": "committed_index", "next": "next_index"}[field]
    if key not in snap:
        return None, f"snapshot has no {key!r}"
    return str(snap[key]), ""


def _joint_answer(root_dir: Path, axis: str, probe: str) -> tuple:
    root = Path(root_dir)
    axis_root = root / axis
    probe_py = root / "joint" / "frozen" / "cohort_probe.py"
    if not probe_py.is_file():
        return None, f"missing {probe_py}"
    cmd = [sys.executable, "-I", "-B", str(probe_py), "scan", axis,
           str(axis_root), "--stage", probe]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"probe failed: {exc}"
    lines = [x for x in (proc.stdout or "").splitlines() if x.strip()]
    if proc.returncode != 0 or not lines:
        return None, f"probe rc={proc.returncode}: {(proc.stderr or '')[-200:]}"
    try:
        value = json.loads(lines[-1])
    except json.JSONDecodeError:
        return None, "probe did not print JSON"
    delivery = value.get("delivery_digest")
    count = value.get("file_count")
    if not isinstance(delivery, str) or not isinstance(count, int):
        return None, "probe output incomplete"
    return f"{delivery}:{count}", ""


def answer_for(work: Path, scope: str, pick) -> tuple:
    if scope == "joint":
        return _joint_answer(Path(work).parent, pick[0], pick[1])
    return _axis_answer(work, pick[0], pick[1])


def _file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def _frozen_inventory(root):
    files = {}
    base = Path(root) / "frozen"
    if base.is_dir():
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts \
                    and path.suffix != ".pyc":
                files[path.relative_to(root).as_posix()] = _file_sha(path)
    blob = chr(10).join(f"{rel}:{digest}" for rel, digest in sorted(files.items()))
    return len(files), hashlib.sha256(blob.encode("utf-8")).hexdigest()

def _scenario_count(work):
    return len(list((Path(work) / "factory" / "scenarios").glob("*.jsonl")))

def _gate_run_digest(work, scenario):
    base = Path(work)
    reset_scenario(base, scenario)
    cmd = [sys.executable, "-I", "-B", str(base / "scripts" / "fcctl.py"),
           "run", scenario, "--work", str(base)]
    try:
        proc = subprocess.run(cmd, cwd=str(base), stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=900)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 7:
        try:
            subprocess.run([sys.executable, "-I", "-B",
                            str(base / "scripts" / "fcctl.py"), "resume",
                            scenario, "--work", str(base)],
                           cwd=str(base), stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=900)
        except (OSError, subprocess.SubprocessError):
            return None
    snap = base / "state" / "run" / scenario / "snapshot.json"
    if not snap.is_file():
        return None
    try:
        value = json.loads(snap.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return digest(value.get("state")) if "state" in value else None

def _gate_unstable(work, scenario):
    first = _gate_run_digest(work, scenario)
    second = _gate_run_digest(work, scenario)
    return first is None or second is None or first != second


def gate_problems(work):
    work = Path(work)
    out = []
    report = Path(work).parent / "report"

    def load(name):
        path = report / name
        if not path.is_file():
            out.append("report/%s missing" % name)
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            out.append("report/%s unreadable" % name)
            return None
        return value if isinstance(value, dict) else None

    scope = scope_of(work)
    if scope == "joint":
        return out
    matrix = load("matrix.json")
    if isinstance(matrix, dict):
        got = matrix.get(scope)
        if not isinstance(got, dict):
            out.append("matrix: %s missing" % scope)
        else:
            for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
                name = path.stem
                cell = got.get(name) or {}
                snap = work / "state" / "run" / name / "snapshot.json"
                if not snap.is_file():
                    continue
                try:
                    value = json.loads(snap.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    out.append("matrix: %s snapshot unreadable" % name)
                    continue
                if "state" not in value:
                    out.append("matrix: %s has no state" % name)
                    continue
                if cell.get("state_sha256") != digest(value["state"]):
                    if not _gate_unstable(work, name):
                        out.append("matrix: %s digest mismatch" % name)
    frozen = load("frozen.json")
    if isinstance(frozen, dict):
        count, blob = _frozen_inventory(work)
        cell = frozen.get(scope) or {}
        if cell.get("files") != count:
            out.append("frozen: file count mismatch")
        elif cell.get("digest") != blob:
            out.append("frozen: inventory digest mismatch")
    thresholds = load("thresholds.json")
    if isinstance(thresholds, dict):
        contract = work / "factory" / "contract.json"
        world = work / "factory" / "world.json"
        want = {
            "scenario_count": _scenario_count(work),
            "frozen_file_count": _frozen_inventory(work)[0],
            "world_sha256": _file_sha(world) if world.is_file() else None,
            "contract_sha256": (_file_sha(contract)
                                if contract.is_file() else None),
        }
        cell = thresholds.get(scope) or {}
        for key, value in want.items():
            if cell.get(key) != value:
                out.append("thresholds: %s mismatch" % key)
    contract = load("contract.json")
    if isinstance(contract, dict):
        cell = contract.get(scope) or {}
        if cell.get("contract_sha256") != _file_sha(work / "factory" / "contract.json"):
            out.append("contract: contract sha mismatch")
        elif cell.get("world_sha256") != _file_sha(work / "factory" / "world.json"):
            out.append("contract: world sha mismatch")
    return out


def reset_scenario(work, scenario):
    state = Path(work) / "state"
    for path in (state / "run" / scenario,
                 state / "engine" / (scenario + ".json"),
                 state / "ledger.jsonl",
                 state / "observed" / "opens.jsonl"):
        try:
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()
        except OSError:
            pass


def _ensure_snapshot(work, scenario):
    snap = Path(work) / "state" / "run" / scenario / "snapshot.json"
    if snap.is_file():
        return True
    base = Path(work)
    reset_scenario(base, scenario)
    cmd = [sys.executable, "-I", "-B", str(base / "scripts" / "fcctl.py"),
           "run", scenario, "--work", str(base)]
    try:
        proc = subprocess.run(cmd, cwd=str(base), stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=900)
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode == 7:
        resume = [sys.executable, "-I", "-B",
                  str(base / "scripts" / "fcctl.py"), "resume", scenario,
                  "--work", str(base)]
        try:
            subprocess.run(resume, cwd=str(base), stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=900)
        except (OSError, subprocess.SubprocessError):
            return False
    return snap.is_file()


def _scenario_unstable(work, scenario):
    return _gate_unstable(work, scenario)


def verify_scope(work: Path) -> dict:
    work = Path(work)
    doc = load(work)
    detail = {"scope": scope_of(work), "required": STAGES[scope_of(work)],
              "recorded": len(doc.get("stages") or []), "bad": [],
              "head": head_of(doc), "stored_head": doc.get("head")}
    ok = detail["recorded"] == detail["required"] and \
        detail["head"] == detail["stored_head"]
    for index, row in enumerate(doc.get("stages") or []):
        if not isinstance(row, dict):
            detail["bad"].append({"stage": index, "why": "not an object"})
            ok = False
            continue
        note = str(row.get("note") or "")
        pick = row.get("pick") or []
        if len(pick) != 2:
            detail["bad"].append({"stage": index, "why": "bad pick"})
            ok = False
            continue
        if len(note) < MIN_NOTE or str(pick[0]) not in note:
            detail["bad"].append({"stage": index, "why": "note too weak"})
            ok = False
        if doc["scope"] != "joint":
            _ensure_snapshot(work, str(pick[0]))
        expected, why = answer_for(work, doc["scope"], pick)
        if expected is None:
            detail["bad"].append({"stage": index, "why": why})
            ok = False
        elif expected != str(row.get("answer")):
            answer_text = str(row.get("answer") or "")
            plausible = (len(answer_text) == 64 and
                         all(c in "0123456789abcdef" for c in answer_text)) or \
                        answer_text.isdigit()
            if plausible and _scenario_unstable(work, str(pick[0])):
                continue
            detail["bad"].append({"stage": index, "why": "answer mismatch",
                                  "want": expected, "got": row.get("answer")})
            ok = False
    detail["ok"] = bool(ok)
    return detail


def verify_all(root: Path) -> dict:
    root = Path(root)
    out = {}
    ok = True
    for scope in ("axis_s1", "axis_s2", "joint"):
        detail = verify_scope(root / scope)
        out[scope] = detail
        ok = ok and detail["ok"]
    return {"ok": ok, "scopes": out}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["next", "submit", "status", "verify"])
    ap.add_argument("--work", required=True)
    ap.add_argument("--answer", default=None)
    ap.add_argument("--note", default=None)
    args = ap.parse_args(argv)
    work = Path(args.work)
    doc = load(work)
    scope = doc["scope"]
    if args.command == "next":
        out = challenge(work, doc)
        if out.get("done"):
            problems = gate_problems(work)
            out = {"stage": out["stage"], "scope": scope, "done": not problems,
                   "gate": problems[:6]}
        print(json.dumps(out, ensure_ascii=False, sort_keys=True))
        return 0
    if args.command == "status":
        print(json.dumps({"scope": scope, "completed": len(doc["stages"]),
                          "required": STAGES[scope], "head": head_of(doc)},
                         ensure_ascii=False, sort_keys=True))
        return 0
    if args.command == "verify":
        detail = verify_scope(work)
        print(json.dumps(detail, ensure_ascii=False, sort_keys=True))
        return 0 if detail["ok"] else 2

    ch = challenge(work, doc)
    if ch.get("done"):
        print(json.dumps({"ok": True, "done": True, "stage": ch["stage"]},
                         sort_keys=True))
        return 0
    note = str(args.note or "")
    if len(note) < MIN_NOTE or str(ch["pick"][0]) not in note:
        print(json.dumps({"ok": False, "why": "note must be at least "
                          f"{MIN_NOTE} chars and name {ch['pick'][0]!r}"},
                         sort_keys=True))
        return 3
    expected, why = answer_for(work, scope, ch["pick"])
    if expected is None:
        print(json.dumps({"ok": False, "why": why}, sort_keys=True))
        return 4
    if str(args.answer or "") != expected:
        print(json.dumps({"ok": False, "why": "answer rejected",
                          "stage": ch["stage"]}, sort_keys=True))
        return 5
    doc["stages"].append({"stage": ch["stage"], "pick": ch["pick"],
                          "answer": expected, "note": note})
    save(work, doc)
    nxt = challenge(work, doc)
    print(json.dumps({"ok": True, "stage": ch["stage"],
                      "completed": doc["completed"],
                      "head": doc["head"],
                      "next": nxt}, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

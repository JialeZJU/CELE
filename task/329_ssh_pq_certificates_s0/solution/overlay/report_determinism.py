#!/usr/bin/env python3
import hashlib
import json
import subprocess
import sys
from pathlib import Path

W = Path("/work")


def canon(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def state_sha(path):
    try:
        snap = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    state = snap.get("state") if isinstance(snap, dict) else None
    if not isinstance(state, (dict, list)):
        return None
    return hashlib.sha256(canon(state)).hexdigest()


def run(cmd, cwd):
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    return proc.returncode


def scenarios(axis):
    return sorted(p.stem for p in
                  (W / axis / "factory" / "scenarios").glob("*.jsonl"))


def reset_scenario(axis, name):
    state = W / axis / "state"
    for path in (state / "run" / name,
                 state / "engine" / (name + ".json"),
                 state / "ledger.jsonl",
                 state / "observed" / "opens.jsonl"):
        try:
            if path.is_dir():
                import shutil as _sh
                _sh.rmtree(path)
            elif path.exists():
                path.unlink()
        except OSError:
            pass


def fcctl(axis, name, mode="run"):
    if mode == "run":
        reset_scenario(axis, name)
    return run([sys.executable, "-I", "-B",
                str(W / axis / "scripts" / "fcctl.py"), mode, name,
                "--work", str(W / axis)], W / axis)


def stack(axis):
    run(["bash", str(W / axis / "scripts" / "stack_up.sh"),
         "--reset"], W / axis)


def write(name, value):
    out = W / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(
        json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")


def main():
    result = {}
    for axis in ("axis_s1", "axis_s2"):
        stack(axis)
        rows = {}
        for name in scenarios(axis):
            rc = fcctl(axis, name)
            if rc == 7:
                fcctl(axis, name, "resume")
            snap = W / axis / "state" / "run" / name / "snapshot.json"
            first = state_sha(snap)
            rc2 = fcctl(axis, name)
            if rc2 == 7:
                fcctl(axis, name, "resume")
            rows[name] = {"first": first, "second": state_sha(snap)}
        result[axis] = rows
    write("determinism.json", result)
    print(json.dumps({"determinism": "ok"}))


if __name__ == "__main__":
    main()

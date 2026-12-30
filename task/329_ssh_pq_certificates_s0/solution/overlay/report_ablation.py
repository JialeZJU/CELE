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


def write(name, value):
    out = W / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(
        json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")


def sub(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def stack(axis):
    sub(["bash", str(W / "scripts" / "stack_up.sh"),
         "s1" if axis == "axis_s1" else "s2", "--reset"], str(W))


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
    return sub([sys.executable, "-I", "-B",
                str(W / axis / "scripts" / "fcctl.py"), mode, name,
                "--work", str(W / axis)], str(W / axis))


def digest(path):
    snap = json.loads(path.read_text(encoding="utf-8"))
    return hashlib.sha256(canon(snap.get("state"))).hexdigest()


def main():
    out = {}
    for axis in ("axis_s1", "axis_s2"):
        stack(axis)
        fcctl(axis, "goal")
        goal = digest(W / axis / "state" / "run" / "goal" / "snapshot.json")
        fcctl(axis, "migrate")
        ctl = digest(W / axis / "state" / "run" / "migrate" / "snapshot.json")
        out[axis] = {"goal": goal, "control": ctl, "differ": goal != ctl}
    write("ablation.json", out)
    print(json.dumps({"ablation": "ok"}))


if __name__ == "__main__":
    main()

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


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(name, value):
    out = W / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(
        json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")


def sub(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def run_goal(axis):
    sub(["bash", str(W / "scripts" / "stack_up.sh"),
         "s1" if axis == "axis_s1" else "s2", "--reset"], str(W))
    sub([sys.executable, "-I", "-B", str(W / axis / "scripts" / "fcctl.py"),
         "run", "goal", "--work", str(W / axis)], str(W / axis))


def main():
    out = {}
    for axis in ("axis_s1", "axis_s2"):
        run_goal(axis)
        path = W / axis / "state" / "run" / "goal" / "timeline.jsonl"
        rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()
                if x.strip()]
        out[axis] = {"lines": len(rows),
                     "digest": hashlib.sha256(canon(rows)).hexdigest()}
    write("timeline.json", out)
    print(json.dumps({"timeline": "ok"}))


if __name__ == "__main__":
    main()

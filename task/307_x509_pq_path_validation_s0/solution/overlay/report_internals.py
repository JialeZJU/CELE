#!/usr/bin/env python3
import hashlib
import json
import subprocess
import sys
from pathlib import Path

W = Path("/work")
J = W / "joint"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(name, value):
    out = W / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(
        json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")


def run(cmd, cwd):
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    return proc.returncode, proc.stdout or ""


def lines(path):
    try:
        return len([x for x in path.read_text(encoding="utf-8").splitlines()
                    if x.strip()])
    except OSError:
        return 0


def main():
    out = {}
    for axis in ("axis_s1", "axis_s2"):
        subprocess.run(["bash", str(W / "scripts" / "stack_up.sh"),
                        "s1" if axis == "axis_s1" else "s2", "--reset"],
                       cwd=str(W), check=False)
        subprocess.run([sys.executable, "-I", "-B",
                        str(W / axis / "scripts" / "fcctl.py"), "run", "goal",
                        "--work", str(W / axis)], cwd=str(W / axis), check=False)
        out[axis] = {
            "opens": lines(W / axis / "state" / "observed" / "opens.jsonl"),
            "ledger": lines(W / axis / "state" / "ledger.jsonl"),
            "timeline": lines(W / axis / "state" / "run" / "goal"
                              / "timeline.jsonl"),
        }
    write("internals.json", out)
    print(json.dumps({"internals": "ok"}))


if __name__ == "__main__":
    main()

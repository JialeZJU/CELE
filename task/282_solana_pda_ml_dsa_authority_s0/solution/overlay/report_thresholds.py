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


def count_files(base):
    return len([p for p in Path(base).rglob("*")
                if p.is_file() and "__pycache__" not in p.parts
                and p.suffix != ".pyc"])


def axis_thresholds(scope):
    root = W / scope
    return {
        "scenario_count": len(list((root / "factory" / "scenarios").glob("*.jsonl"))),
        "frozen_file_count": count_files(root / "frozen"),
        "world_sha256": sha(root / "factory" / "world.json"),
        "contract_sha256": sha(root / "factory" / "contract.json"),
    }


def main():
    plan_b = json.loads((J / "factory" / "plan_b.json").read_text(encoding="utf-8"))
    out = {
        "axis_s1": axis_thresholds("axis_s1"),
        "axis_s2": axis_thresholds("axis_s2"),
        "joint": {
            "frozen_file_count": count_files(J / "frozen"),
            "contract_sha256": sha(J / "factory" / "contract.json"),
            "plan_generation": int(plan_b.get("generation", 2)),
        },
    }
    write("thresholds.json", out)
    print(json.dumps({"thresholds": "ok"}))


if __name__ == "__main__":
    main()

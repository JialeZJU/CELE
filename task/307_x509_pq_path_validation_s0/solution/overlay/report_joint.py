#!/usr/bin/env python3
import json
import subprocess
import sys
from pathlib import Path

W = Path("/work")
J = W / "joint"
FAULTS = ["after-prepare-axis_s1", "after-prepare-axis_s2", "after-decision",
          "after-publish-axis_s1", "after-publish-axis_s2", "after-seal"]


def apply(txid, plan, fault=None):
    cmd = [sys.executable, "-m", "rollout", "--work", str(J), "apply",
           "--txid", txid, "--plan", str(J / "factory" / plan)]
    if fault:
        cmd += ["--fault", fault]
    return subprocess.run(cmd, cwd=str(J / "service" / "src"),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True)


def reset():
    subprocess.run([sys.executable, "-c",
                    "import shutil,pathlib;shutil.rmtree('/work/joint/state',"
                    "ignore_errors=True);pathlib.Path('/work/joint/state')"
                    ".mkdir(parents=True,exist_ok=True)"], check=False)


def status_generation():
    proc = subprocess.run([sys.executable, "-m", "rollout", "--work", str(J),
                           "status"], cwd=str(J / "service" / "src"),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True)
    for line in reversed((proc.stdout or "").splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value.get("committed_generation")
    return None


def main():
    faults = {}
    for point in FAULTS:
        reset()
        crash = apply("hard-a", "plan_a.json", point)
        recover = subprocess.run(
            [sys.executable, "-m", "rollout", "--work", str(J), "recover"],
            cwd=str(J / "service" / "src"), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        commit = apply("hard-b", "plan_b.json")
        faults[point] = {"crash_rc": crash.returncode,
                         "recover_rc": recover.returncode,
                         "generation": status_generation()}
    out = W / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / "joint.json").write_text(
        json.dumps({"faults": faults}, ensure_ascii=False, indent=1,
                   sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"joint": "ok"}))


if __name__ == "__main__":
    main()

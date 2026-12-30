#!/usr/bin/env python3
import json
import subprocess
import sys
from pathlib import Path

W = Path("/work")
J = W / "joint"
FAULTS = ["after-prepare-axis_s1", "after-prepare-axis_s2", "after-decision",
          "after-publish-axis_s1", "after-publish-axis_s2", "after-seal"]


def sub(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def reset():
    sub([sys.executable, "-c",
         "import shutil,pathlib;shutil.rmtree('/work/joint/state',"
         "ignore_errors=True);pathlib.Path('/work/joint/state')"
         ".mkdir(parents=True,exist_ok=True)"], str(W))


def status():
    proc = sub([sys.executable, "-m", "rollout", "--work", str(J), "status"],
               str(J / "service" / "src"))
    for line in reversed((proc.stdout or "").splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def main():
    out = {}
    for point in FAULTS:
        reset()
        sub([sys.executable, "-m", "rollout", "--work", str(J), "apply",
             "--txid", "hard-a", "--plan", str(J / "factory" / "plan_a.json"),
             "--fault", point], str(J / "service" / "src"))
        sub([sys.executable, "-m", "rollout", "--work", str(J), "recover"],
            str(J / "service" / "src"))
        sub([sys.executable, "-m", "rollout", "--work", str(J), "apply",
             "--txid", "hard-b", "--plan", str(J / "factory" / "plan_b.json")],
            str(J / "service" / "src"))
        state = status()
        rows = []
        journal = J / "state" / "journal.jsonl"
        if journal.is_file():
            rows = [json.loads(x) for x in journal.read_text(encoding="utf-8")
                    .splitlines() if x.strip()]
        prev, chain_ok = "0" * 64, True
        for row in rows:
            body = {k: v for k, v in row.items() if k != "hash"}
            digest = __import__("hashlib").sha256(json.dumps(
                body, ensure_ascii=False, sort_keys=True,
                separators=(",", ":")).encode("utf-8")).hexdigest()
            if row.get("hash") != digest:
                chain_ok = False
            prev = row.get("hash")
        commits = sum(1 for r in rows if r.get("kind") == "commit")
        out[point] = {"commit_count": commits,
                      "generation": state.get("committed_generation"),
                      "chain_ok": chain_ok}
    report = W / "report"
    report.mkdir(parents=True, exist_ok=True)
    (report / "joint_faults2.json").write_text(
        json.dumps({"faults": out}, ensure_ascii=False, indent=1,
                   sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"joint_faults": "ok"}))


if __name__ == "__main__":
    main()

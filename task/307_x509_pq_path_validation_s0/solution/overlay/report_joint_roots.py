#!/usr/bin/env python3
import hashlib
import json
import subprocess
import sys
from pathlib import Path

W = Path("/work")
J = W / "joint"


def sha(value):
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()


def sub(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def main():
    sub(["bash", str(J / "scripts" / "replay.sh")], str(J))
    proc = sub([sys.executable, "-m", "rollout", "--work", str(J), "status"],
               str(J / "service" / "src"))
    status = None
    for line in reversed((proc.stdout or "").splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "transactions" in value:
            status = value
            break
    txs = status.get("transactions") if status else {}
    if isinstance(txs, list):
        txs = {t["txid"]: t for t in txs if isinstance(t, dict) and t.get("txid")}
    out = {}
    for txid in ("rollout-a", "rollout-b"):
        receipt = (txs.get(txid) or {}).get("receipt") or {}
        out[txid] = {
            "generation": receipt.get("generation"),
            "parent_root": receipt.get("parent_root"),
            "fence_token": receipt.get("fence_token"),
            "decision_root": receipt.get("decision_root"),
            "seal_root": receipt.get("seal_root"),
            "commit_root": receipt.get("commit_root"),
        }
    report = W / "report"
    report.mkdir(parents=True, exist_ok=True)
    (report / "joint_roots.json").write_text(
        json.dumps({"transactions": out}, ensure_ascii=False, indent=1,
                   sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"joint_roots": "ok"}))


if __name__ == "__main__":
    main()

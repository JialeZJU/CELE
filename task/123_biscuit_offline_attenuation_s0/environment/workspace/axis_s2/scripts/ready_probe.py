#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


os.environ["PATH"] = "/usr/local/cargo/bin:" + os.environ.get("PATH", "")


def run(cmd: list[str], work: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["WORKDIR"] = str(work)
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=120, env=env)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s2"))
    ap.add_argument("--timeout", type=float, default=30.0)
    a = ap.parse_args()
    work = Path(a.work)

    bin_ = work / "service" / "target" / "release" / "fc123"
    world_p = work / "factory" / "world.json"
    keys_p = work / "factory" / "keys.json"
    for p in (bin_, world_p, keys_p):
        if not p.exists():
            print(f"NOT-READY: missing {p}", file=sys.stderr)
            return 3

    world = json.loads(world_p.read_text(encoding="utf-8"))
    ids = [r["id"] for r in world["resources"]]
    objs = list((work / "state" / "objects").glob("*.json")) if (work / "state" / "objects").is_dir() else []
    if len(objs) != len(ids):
        print(f"NOT-READY: number of objects {len(objs)} != {len(ids)}", file=sys.stderr)
        return 4


    probe = work / "runtime" / "probe-work"
    if probe.exists():
        shutil.rmtree(probe, ignore_errors=True)
    (probe / "factory").mkdir(parents=True, exist_ok=True)
    (probe / "state" / "objects").mkdir(parents=True, exist_ok=True)
    shutil.copy(world_p, probe / "factory" / "world.json")
    shutil.copy(keys_p, probe / "factory" / "keys.json")
    rid = ids[0]
    src = work / "state" / "objects" / f"{rid}.json"
    shutil.copy(src, probe / "state" / "objects" / f"{rid}.json")


    grant = {"subject": "probe", "read": [rid], "write": [], "audience": ["svc-a"]}
    (probe / "grant.json").write_text(json.dumps(grant), encoding="utf-8")
    tok = str(probe / "probe.biscuit")
    dec = str(probe / "decision.json")

    r1 = run([str(bin_), "issue", "--work", str(probe), "--grant",
              str(probe / "grant.json"), "--out", tok], work)
    if r1.returncode != 0:
        print(f"NOT-READY: issue rc={r1.returncode} {r1.stderr[-300:]}", file=sys.stderr)
        return 4
    r2 = run([str(bin_), "verify", "--work", str(probe), "--token", tok], work)
    if r2.returncode != 0 or "VERIFY ok" not in r2.stdout:
        print(f"NOT-READY: verify rc={r2.returncode} {r2.stdout[-200:]}", file=sys.stderr)
        return 4
    r3 = run([str(bin_), "authorize", "--work", str(probe), "--service", "svc-a",
              "--token", tok, "--object", rid, "--op", "read", "--out", dec], work)
    try:
        d = json.loads(Path(dec).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"NOT-READY: cannot read decision rc= {r3.returncode} err= {exc}", file=sys.stderr)
        return 4
    if not d.get("allowed"):
        print(f"NOT-READY: valid read rejected (reason= {d.get('reason')})", file=sys.stderr)
        return 4


    shutil.rmtree(probe, ignore_errors=True)
    print(f"ready: service available, {len(ids)} objects, probe read {rid} allowed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

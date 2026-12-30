#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time


def probe(work: str):
    env = dict(os.environ)
    env["PYTHONPATH"] = (os.path.join(work, "service", "src") + os.pathsep
                         + os.path.join(work, "factory") + os.pathsep
                         + env.get("PYTHONPATH", ""))
    env["PATH"] = "/usr/local/bin:" + env.get("PATH", "")
    env["WORKDIR"] = work
    try:
        r = subprocess.run([sys.executable, "-m", "fc96", "observe", "--work", work],
                           capture_output=True, text=True, errors="replace",
                           timeout=120, env=env)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    obj = None
    for line in reversed((r.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                obj = None
            if obj is not None:
                break
    if obj is None:
        return False, f"no JSON (rc={r.returncode}) {(r.stderr or '')[-200:]}"
    return bool(obj.get("ok")) and "snapshots" in obj, json.dumps(obj, ensure_ascii=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s2"))
    ap.add_argument("--timeout", type=float, default=60.0)
    a = ap.parse_args()
    deadline = time.time() + a.timeout
    last = ""
    while time.time() < deadline:
        ok, last = probe(a.work)
        if ok:
            print(f"ready: {last[:400]}")
            return 0
        time.sleep(0.3)
    print(f"NOT-READY after {a.timeout}s: {last}", file=sys.stderr)
    return 4


if __name__ == "__main__":
    sys.exit(main())

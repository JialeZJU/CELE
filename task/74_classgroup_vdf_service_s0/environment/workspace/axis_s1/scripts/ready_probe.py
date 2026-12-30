#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request

PORTS = {"coordinator": 9500, "w1": 9501, "w2": 9502}


def probe(port: int, timeout: float = 2.0):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz",
                                    timeout=timeout) as r:
            body = json.loads(r.read().decode("utf-8") or "{}")
        return bool(body.get("ok")), f"{body.get('role')}/{body.get('id', '')}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def all_ready():
    seen = {}
    for name, port in PORTS.items():
        ok, why = probe(port)
        seen[name] = True if ok else why
    return all(v is True for v in seen.values()), seen


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s1"))
    ap.add_argument("--timeout", type=float, default=60.0)
    a = ap.parse_args()
    deadline = time.time() + a.timeout
    last = {}
    while time.time() < deadline:
        ok, last = all_ready()
        if ok:
            print(f"ready: {json.dumps(last, ensure_ascii=False)}")
            return 0
        time.sleep(0.3)
    print(f"NOT-READY after {a.timeout}s: "
          f"{json.dumps(last, ensure_ascii=False, default=str)}", file=sys.stderr)
    return 4


if __name__ == "__main__":
    sys.exit(main())

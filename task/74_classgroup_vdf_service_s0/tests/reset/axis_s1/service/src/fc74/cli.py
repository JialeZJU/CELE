from __future__ import annotations

import argparse
import json
import sys
import urllib.request

COORD = "http://127.0.0.1:9500"


def _get(path: str):
    with urllib.request.urlopen(COORD + path, timeout=15) as r:
        return json.loads(r.read() or b"{}")


def _post(path: str, obj: dict):
    req = urllib.request.Request(
        COORD + path, data=json.dumps(obj).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"{}")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="fc74")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("coordinator")
    p.add_argument("--work", default="/work/axis_s1")
    p.add_argument("--port", type=int, default=9500)

    p = sub.add_parser("worker")
    p.add_argument("--work", default="/work/axis_s1")
    p.add_argument("--id", default="w1")
    p.add_argument("--port", type=int, default=9501)

    p = sub.add_parser("run")
    p.add_argument("--job", required=True)

    p = sub.add_parser("status")
    p.add_argument("--job")

    p = sub.add_parser("artifact")
    p.add_argument("--job", required=True)
    p.add_argument("--out", required=True)

    a = ap.parse_args(argv)
    from .server import run_coordinator, run_worker

    if a.cmd == "coordinator":
        run_coordinator(a.work, a.port)
        return 0
    if a.cmd == "worker":
        run_worker(a.work, a.id, a.port)
        return 0
    if a.cmd == "run":
        print(json.dumps(_post(f"/jobs/{a.job}/run", {}), ensure_ascii=False))
        return 0
    if a.cmd == "status":
        if a.job:
            print(json.dumps(_get(f"/jobs/{a.job}"), ensure_ascii=False, indent=1))
        else:
            print(json.dumps(_get("/jobs"), ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "artifact":
        with urllib.request.urlopen(f"{COORD}/jobs/{a.job}/artifact", timeout=15) as r:
            blob = r.read()
        open(a.out, "wb").write(blob)
        print(f"wrote {len(blob)} bytes -> {a.out}")
        return 0
    return 2

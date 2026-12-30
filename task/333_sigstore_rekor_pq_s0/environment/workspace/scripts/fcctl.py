#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path


def _exclusions(work: Path) -> list:
    return ["/usr", "/lib", "/lib64", "/etc", "/proc", "/dev", "/tmp", "/var",
            str(work / "scripts"), str(work / "frozen"), str(work / "service"),
            str(work / "state" / "observed")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["run", "resume"])
    ap.add_argument("scenario")
    ap.add_argument("--work", default="/work/axis_s1")
    args = ap.parse_args()

    work = Path(args.work)
    sys.path.insert(0, str(work))
    sys.path.insert(0, str(work / "service" / "src"))

    from frozen import fcobs
    from frozen import fcworld as W

    fcobs.install()
    fcobs.start(_exclusions(work))

    result = None
    rc = 0
    try:
        contract = W.contract(work)
        world = W.world(work)
        params = W.params(work)
        events = W.scenario(work, args.scenario)
        from pqcx import service as svc
        if args.mode == "run":
            result = svc.run_scenario(work, contract, world, params,
                                      args.scenario, events)
        else:
            result = svc.resume_scenario(work, contract, world, params,
                                         args.scenario, events)
        if result.get("crashed"):
            rc = 7
    except Exception as exc:
        rc = 3
        result = {"driver_error": f"{type(exc).__name__}: {exc}",
                  "traceback": traceback.format_exc()[-1500:]}
    finally:
        fcobs.stop(work / "state" / "observed" / "opens.jsonl")

    print(json.dumps({"mode": args.mode, "scenario": args.scenario, "rc": rc,
                      "results": result}, ensure_ascii=False, default=str))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

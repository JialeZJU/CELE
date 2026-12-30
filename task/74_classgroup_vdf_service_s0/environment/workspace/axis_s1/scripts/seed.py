#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys


def _dig(o) -> str:
    return hashlib.sha256(json.dumps(o, sort_keys=True, ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s1"))
    a = ap.parse_args()
    work = a.work

    policy = json.load(open(os.path.join(work, "factory", "policy.json"),
                            encoding="utf-8"))
    specs = json.load(open(os.path.join(work, "factory", "jobs.json"),
                           encoding="utf-8"))

    jobs_dir = os.path.join(work, "state", "jobs")
    os.makedirs(jobs_dir, exist_ok=True)
    os.makedirs(os.path.join(work, "state", "proofs"), exist_ok=True)

    created = 0
    for j in specs["jobs"]:
        p = os.path.join(jobs_dir, j["job_id"] + ".json")
        if os.path.exists(p):
            continue
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({
                "job_id": j["job_id"], "status": "pending", "attempts": 0,
                "iterations_used": None, "artifact": None, "via": None,
                "progress_s": 0.0, "updated_at": 0.0,
            }, ensure_ascii=False, indent=1) + "\n")
        created += 1

    world = {
        "jobs": len(specs["jobs"]),
        "job_ids": [j["job_id"] for j in specs["jobs"]],
        "challenge_domain": policy["challenge_domain"],
        "discriminant_bits": policy["vdf"]["discriminant_bits"],
        "approved_iterations": {j["job_id"]: j["approved_iterations"]
                                for j in specs["jobs"]},
        "jobs_digest": _dig(specs),
        "policy_digest": _dig(policy),
    }
    with open(os.path.join(work, "world.json"), "w", encoding="utf-8",
              newline="\n") as fh:
        fh.write(json.dumps(world, ensure_ascii=False, indent=1) + "\n")
    print(f"seed.py : world ready jobs = {len(specs['jobs'])} new = {created}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

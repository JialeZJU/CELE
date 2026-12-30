#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="/work/axis_s1")
    a = ap.parse_args()
    work = Path(a.work)
    fac = work / "factory"
    problems = []

    for rel in ("CONTRACT.md", "approvals.json", "release.json",
                "registrations.jsonl", "witness_log.jsonl"):
        if not (fac / rel).is_file():
            problems.append(f"factory/ {rel} missing;")
    bundles = sorted((fac / "bundles").glob("*.json")) if (fac / "bundles").is_dir() else []
    if not bundles:
        problems.append("factory/bundles/*.json missing")

    if not problems:
        from seed import canonical_message
        release = json.loads((fac / "release.json").read_text(encoding="utf-8"))
        fp = json.loads((fac / "derived" / "fingerprint.json").read_text(encoding="utf-8"))
        want = hashlib.sha256(canonical_message(release)).hexdigest()
        if fp.get("canonical_sha256") != want:
            problems.append("Derived fingerprint does not match release.json (was the seed re-run?);")
        if int(fp.get("threshold", 0)) <= 0:
            problems.append("Threshold is invalid")


    try:
        sys.path.insert(0, str(work / "service" / "src"))
        from fcwit import backend
        backend.lib_path()
    except Exception as exc:
        problems.append(f"libfc137.so Load failed: {type(exc).__name__} : {exc}")

    if problems:
        for p in problems:
            print(f"ready_probe: {p}", file=sys.stderr)
        return 1
    print(f"ready_probe: ok (bundles={len(bundles)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

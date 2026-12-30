#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s1"))
    ap.add_argument("--object", required=True)
    ap.add_argument("--to-version", type=int, default=None)
    ap.add_argument("--to-region", default=None)
    ap.add_argument("--content", default=None)
    ap.add_argument("--bump", action="store_true",
                    help=None)
    a = ap.parse_args()

    p = Path(a.work) / "state" / "objects" / f"{a.object}.json"
    if not p.exists():
        print(f"object_event: object {a.object} does not exist ({p})", file=sys.stderr)
        return 3
    doc = json.loads(p.read_text(encoding="utf-8"))

    changed = False
    if a.bump:
        doc["version"] = int(doc.get("version", 1)) + 1
        changed = True
    if a.to_version is not None:
        if a.to_version < 1:
            print("object_event: --to-version must be >= 1", file=sys.stderr)
            return 4
        doc["version"] = int(a.to_version)
        changed = True
    if a.to_region is not None:
        doc["region"] = str(a.to_region)
        changed = True
    if a.content is not None:
        doc["content"] = str(a.content)
        changed = True
    if not changed:
        print("object_event: no events provided (--to-version / --to-region / --content / --bump)",
              file=sys.stderr)
        return 4

    p.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
                 encoding="utf-8", newline="\n")
    print(json.dumps({"event": "object", "object": a.object,
                      "region": doc.get("region"), "version": doc.get("version")},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

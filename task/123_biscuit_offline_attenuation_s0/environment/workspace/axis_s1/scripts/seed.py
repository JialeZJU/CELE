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
    a = ap.parse_args()
    work = Path(a.work)

    world = json.loads((work / "factory" / "world.json").read_text(encoding="utf-8"))
    objdir = work / "state" / "objects"
    objdir.mkdir(parents=True, exist_ok=True)

    n = 0
    for r in world["resources"]:


        doc = {"id": r["id"], "region": r["region"],
               "content": "v0", "version": int(r.get("version", 1))}
        p = objdir / f"{r['id']}.json"
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
        n += 1

    print(f"seed.py : {n} objects written to {objdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

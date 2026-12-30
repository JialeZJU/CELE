#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path


def _dig(o) -> str:
    return hashlib.sha256(json.dumps(o, sort_keys=True, ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s2"))
    a = ap.parse_args()
    work = Path(a.work)
    fac = work / "factory"
    sys.path.insert(0, str(fac))
    import dlc_proto

    def load(name):
        return json.loads((fac / name).read_text(encoding="utf-8"))

    keys = load("keys.json")
    terms = load("terms.json")
    anns = load("announcements.json")

    for sub in ("state", "runtime"):
        (work / sub).mkdir(parents=True, exist_ok=True)

    def write_once(rel: str, obj) -> None:
        p = work / rel
        if p.exists():
            return
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n",
                       encoding="utf-8", newline="\n")
        os.replace(tmp, p)


    write_once("state/chain.json", dlc_proto.new_chain(1000))

    write_once("state/manager.json", {"contracts": {}, "payouts": []})

    world = {"protocol_version": anns["protocol_version"],
             "oracle_id": anns["oracle_id"],
             "contracts": sorted(terms["contracts"]),
             "announcements": [x["id"] for x in anns["announcements"]],
             "terms_digest": _dig(terms), "announcements_digest": _dig(anns),
             "keys_digest": _dig(keys)}
    (work / "world.json").write_text(
        json.dumps(world, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8", newline="\n")
    print(f"seed.py: World ready height=1000 contracts= {len(world['contracts'])} "
          f"announcements={len(world['announcements'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

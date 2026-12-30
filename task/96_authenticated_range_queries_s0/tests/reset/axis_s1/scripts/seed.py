#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s1"))
    a = ap.parse_args()
    work = Path(a.work)
    for sub in ("state", "runtime"):
        (work / sub).mkdir(parents=True, exist_ok=True)

    fac = work / "factory"
    if str(fac) not in sys.path:
        sys.path.insert(0, str(fac))
    import keyspec as ks
    import ordered_trie as ot

    man = json.loads((fac / "manifest.json").read_text(encoding="utf-8"))
    lease_contract = json.loads((fac / "lease_contract.json").read_text(encoding="utf-8"))
    bills = json.loads((fac / "bills.json").read_text(encoding="utf-8"))["bills"]
    by_snap: dict = {}
    for b in bills:
        by_snap.setdefault(b["snapshot"], []).append(b)

    made = []


    led = work / "state" / "leases.json"
    if not led.exists():
        _write_json(led, {k: dict(v) for k, v
                          in (lease_contract.get("initial_leases") or {}).items()})
        made.append("leases.json")
    rec = work / "state" / "reclaims.json"
    if not rec.exists():
        _write_json(rec, {"reclaims": []})
        made.append("reclaims.json")
    for snap in (man.get("snapshots") or {}):
        recs = work / "state" / f"records_{snap}.json"
        if not recs.exists():
            _write_json(recs, {"snapshot": snap, "records": by_snap.get(snap, [])})
            made.append(f"records_{snap}")
        sp = work / "state" / f"snap_{snap}.json"
        if not sp.exists():
            entries = []
            for b in by_snap.get(snap, []):
                entries.append([ks.encode_key(b["tenant"], b["ts"], b["serial"]).hex(),
                                str(int(b["amount"])).encode("ascii").hex()])
            entries.sort()
            ix = ot.OrderedIndex([(bytes.fromhex(k), bytes.fromhex(v))
                                  for k, v in entries])
            _write_json(sp, {"snapshot": snap, "root": ix.root, "n": ix.n,
                             "count": ix.count, "entries": entries})
            made.append(f"snap_{snap}")
    print(f"seed.py : world {'already exists' if not made else 'ready'} "
          f"snapshots={sorted((man.get('snapshots') or {}))} made={made}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

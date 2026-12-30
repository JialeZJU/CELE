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
    for sub in ("state", "runtime"):
        (work / sub).mkdir(parents=True, exist_ok=True)

    fac = work / "factory"
    if str(fac) not in sys.path:
        sys.path.insert(0, str(fac))
    import threshold_vm as tv

    eon = json.loads((fac / "eon.json").read_text(encoding="utf-8"))
    sc = json.loads((fac / "scenarios.json").read_text(encoding="utf-8"))

    chain_p = work / "state" / "chain.json"
    shares_p = work / "state" / "shares.json"
    belief_p = work / "state" / "belief.json"
    if chain_p.exists():
        print("seed.py: World already exists, remain unchanged")
        return 0

    ch = tv.build_initial_chain(work, eon, sc)
    ch.save()
    shares_p.write_text(json.dumps({}, ensure_ascii=False) + "\n",
                        encoding="utf-8", newline="\n")
    belief_p.write_text(json.dumps({"opened": {}, "executed": [], "refunds": {},
                                    "settled": []}, ensure_ascii=False) + "\n",
                        encoding="utf-8", newline="\n")
    n_adm = len(ch.to_json()["admitted"])
    print(f"seed.py: World ready, batches= {len(sc['batches'])}, admitted= {n_adm} "
          f"threshold={eon['threshold']} num_keypers={eon['num_keypers']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

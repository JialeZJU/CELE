#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def _read(path: Path, default):
    if not path.exists():
        return json.loads(json.dumps(default))
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return json.loads(json.dumps(default))


def _write(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s1"))
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--reason", default="publisher-reclaim")
    a = ap.parse_args()
    work = Path(a.work)
    contract = json.loads((work / "factory" / "lease_contract.json")
                          .read_text(encoding="utf-8"))
    led = _read(work / "state" / "leases.json",
                {k: dict(v) for k, v in (contract.get("initial_leases") or {}).items()})
    cur = dict((led or {}).get(a.snapshot) or {})
    before = int(cur.get("generation") or 0)
    cur["generation"] = before + 1
    cur.setdefault("lease_id", f"L-{a.snapshot}")
    led[a.snapshot] = cur
    _write(work / "state" / "leases.json", led)

    log = _read(work / "state" / "reclaims.json", {"reclaims": []})
    log.setdefault("reclaims", []).append({
        "snapshot": a.snapshot, "lease_id": cur["lease_id"],
        "generation_from": before, "generation_to": cur["generation"],
        "reason": a.reason,
    })
    _write(work / "state" / "reclaims.json", log)
    print(json.dumps({"ok": True, "action": "reclaim", "snapshot": a.snapshot,
                      "generation_from": before,
                      "generation_to": cur["generation"],
                      "reason": a.reason}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

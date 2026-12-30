#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def _read_json(p: Path, default=None):
    if not p.is_file():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _read_jsonl(p: Path) -> list:
    if not p.is_file():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()
            if x.strip() and not x.strip().startswith("#")]


def canonical_message(release: dict) -> bytes:
    return ("fcwit/release|{release_id}|{artifact}|{version}|{digest}"
            .format(**release)).encode("utf-8")


def derive(work: Path) -> dict:
    fac = work / "factory"
    release = _read_json(fac / "release.json", default={}) or {}
    approvals = _read_json(fac / "approvals.json", default={}) or {}
    regs = _read_jsonl(fac / "registrations.jsonl")
    log = _read_jsonl(fac / "witness_log.jsonl")
    msg = canonical_message(release)
    return {
        "release_id": release.get("release_id"),
        "canonical_message": msg.decode("utf-8"),
        "canonical_sha256": hashlib.sha256(msg).hexdigest(),
        "threshold": int(approvals.get("threshold", 0)),
        "approved_subjects": sorted(str(a.get("subject")) for a in approvals.get("approved", [])),
        "registration_subjects": sorted(str(r.get("subject")) for r in regs),
        "logged_subjects": sorted({str(x.get("subject")) for x in log
                                   if str(x.get("release_id")) == str(release.get("release_id"))}),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="/work/axis_s2")
    a = ap.parse_args()
    work = Path(a.work)
    d = work / "factory" / "derived"
    d.mkdir(parents=True, exist_ok=True)
    out = derive(work)
    (d / "fingerprint.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps({"release_id": out["release_id"],
                      "canonical_sha256": out["canonical_sha256"][:16] + "…",
                      "logged": len(out["logged_subjects"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

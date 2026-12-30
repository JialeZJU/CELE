#!/usr/bin/env python3


from __future__ import annotations

from . import bls, registry
from .common import (canonical_message, dst_for_mode, read_json, read_jsonl,
                     write_json)


def certificate_path(work):
    return work / "state" / "certificate.json"


def certify(work, release_id=None) -> dict:
    approvals = read_json(work / "factory" / "approvals.json", default={}) or {}
    release = read_json(work / "factory" / "release.json", default={}) or {}
    release_id = release_id or release.get("release_id")
    mode = "pop"
    msg = canonical_message(release)

    log = [x for x in read_jsonl(work / "factory" / "witness_log.jsonl")
           if str(x.get("release_id")) == str(release_id)]
    agg = bls.aggregate([bytes.fromhex(x["sig"]) for x in log])


    signers = [{"subject": e.get("subject"), "pubkey": e.get("pubkey")}
               for e in registry.load_registry(work).get("entries", [])
               if e.get("active")]

    cert = {
        "release_id": release_id,
        "mode": mode,
        "threshold": int(approvals.get("threshold", 0)),
        "count": len(signers),
        "dst": dst_for_mode(mode),
        "signers": signers,
        "aggregate": agg.hex(),
    }
    write_json(certificate_path(work), cert)
    return cert

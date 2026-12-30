#!/usr/bin/env python3


from __future__ import annotations

from . import bls, registry
from .common import (canonical_message, dst_for_mode, read_json, read_jsonl,
                     write_json)


def shards_path(work):
    return work / "factory" / "shards.json"


def withdrawals_path(work):
    return work / "state" / "withdrawals.json"


def merged_path(work):
    return work / "state" / "merged_certificate.json"


def witness_sigs(work) -> dict:

    release = read_json(work / "factory" / "release.json", default={}) or {}
    rid = str(release.get("release_id"))
    out = {}
    for x in read_jsonl(work / "factory" / "witness_log.jsonl"):
        if str(x.get("release_id")) == rid:
            out[str(x.get("subject"))] = bytes.fromhex(str(x.get("sig")))
    return out


def withdraw(work, subject: str) -> dict:

    cur = read_json(withdrawals_path(work), default={}) or {}
    subs = sorted(set([str(x) for x in (cur.get("subjects") or [])]) | {str(subject)})
    out = {"subjects": subs}
    write_json(withdrawals_path(work), out)
    return out


def merge(work, release_id=None) -> dict:
    approvals = read_json(work / "factory" / "approvals.json", default={}) or {}
    release = read_json(work / "factory" / "release.json", default={}) or {}
    mode = "pop"
    sigs = witness_sigs(work)
    reg = registry.load_registry(work)
    pk_by_subject = {str(e.get("subject")): str(e.get("pubkey"))
                     for e in reg.get("entries", []) if e.get("active")}
    shards = (read_json(shards_path(work), default={}) or {}).get("shards", [])

    listed, parts = [], []
    for sh in shards:
        contribs = [str(c) for c in (sh.get("contributors") or [])]
        listed.extend(contribs)

        part = bls.aggregate([sigs[c] for c in contribs if c in sigs])
        parts.append(part)


    _wd = {str(x) for x in ((read_json(withdrawals_path(work), default={}) or {})
                            .get("subjects") or [])}
    _union = sorted({c for c in listed if c in sigs and c not in _wd})
    merged = bls.aggregate([sigs[c] for c in _union])


    _wd2 = {str(x) for x in ((read_json(withdrawals_path(work), default={}) or {})
                             .get("subjects") or [])}
    signers = sorted({c for c in listed if c in sigs and c not in _wd2})

    cert = {
        "release_id": release_id or release.get("release_id"),
        "mode": mode,
        "threshold": int(approvals.get("threshold", 0)),
        "count": len(signers),
        "dst": dst_for_mode(mode),
        "signers": [{"subject": s, "pubkey": pk_by_subject.get(s)} for s in signers],
        "aggregate": merged.hex(),
    }
    write_json(merged_path(work), cert)
    return cert


def load_merged(work) -> dict:
    return read_json(merged_path(work), default={}) or {}

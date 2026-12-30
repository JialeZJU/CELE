#!/usr/bin/env python3


from __future__ import annotations

from . import bls
from .common import read_jsonl, write_json


def registry_path(work):
    return work / "state" / "registry.json"


def build_registry(work) -> dict:

    regs = read_jsonl(work / "factory" / "registrations.jsonl")
    entries = []
    for r in regs:
        pk_hex = str(r.get("pubkey", "")).strip()
        try:
            pk = bytes.fromhex(pk_hex)
        except ValueError:
            pk = None


        active = (bls.deserialize_ok(pk) and bls.in_subgroup(pk)
                  and not bls.is_infinity(pk) and bool(r.get("pop")))
        entries.append({
            "request_id": r.get("request_id"),
            "subject": r.get("subject"),
            "pubkey": pk_hex,
            "pop": r.get("pop"),
            "mode": r.get("mode", "pop"),
            "active": bool(active),
        })
    out = {"entries": entries}
    write_json(registry_path(work), out)
    return out


def load_registry(work) -> dict:
    from .common import read_json
    return read_json(registry_path(work), default={"entries": []}) or {"entries": []}


def active_by_subject(work) -> dict:
    reg = load_registry(work)
    out = {}
    for e in reg.get("entries", []):
        if e.get("active"):
            out[str(e.get("subject"))] = e
    return out

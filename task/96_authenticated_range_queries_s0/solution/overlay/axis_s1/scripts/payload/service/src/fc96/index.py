from __future__ import annotations

import hashlib

from . import common, keys


def _entries_from_records(work, snapshot: str) -> list:
    out = []
    for rec in common.load_records(work, snapshot):
        k = keys.record_key(work, rec)
        v = str(int(rec["amount"])).encode("ascii")
        out.append((k, v))
    out.sort()
    return out


def build(work, snapshot: str):

    ot = common.trie(work)
    return ot.OrderedIndex(_entries_from_records(work, snapshot))


def load(work, snapshot: str):
    ot = common.trie(work)
    d = common._read(common.snap_path(work, snapshot),
                     {"root": None, "n": 1, "count": 0, "entries": []})
    entries = [(bytes.fromhex(k), bytes.fromhex(v)) for k, v in (d.get("entries") or [])]
    return ot.OrderedIndex(entries)


def save(work, snapshot: str, ix) -> None:
    entries = [[ix.keys[p].hex(), ix.vals[p].hex()] for p in range(ix.count)]
    common._write(common.snap_path(work, snapshot),
                  {"snapshot": snapshot, "root": ix.root, "n": ix.n,
                   "count": ix.count, "entries": entries})


def rebuild(work, snapshot: str):

    ot = common.trie(work)
    ent = []
    for rec in common.load_records(work, snapshot):
        k = keys.record_key(work, rec)
        v = str(int(rec["amount"])).encode("ascii")
        ent.append((k, v))
    ent.sort()
    ix = ot.OrderedIndex(ent)
    save(work, snapshot, ix)
    return ix.root, ix.count

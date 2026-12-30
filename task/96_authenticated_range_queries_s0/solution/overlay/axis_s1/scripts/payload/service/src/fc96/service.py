from __future__ import annotations

import os

from . import common, index, keys, lease

CURSOR_FIELDS = ("root", "hi", "last")


def _fault(override=None) -> str:
    return str(override if override is not None
               else os.environ.get("FC96_SERVICE_FAULT", "")).strip().lower()


def _page_hi_for(ix, p: int, want_hi: bytes):

    if p < ix.count and ix.keys[p] < want_hi:
        return ix.keys[p], True
    return want_hi, False


def _rec_dict(work, ix, p: int) -> dict:
    k, v = ix.keys[p], ix.vals[p]
    tenant, ts, serial = keys.decode_key(work, k)
    try:
        amount = int(v.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        amount = 0
    return {"pos": p, "k": k.hex(), "v": v.hex(), "tenant": tenant, "ts": ts,
            "serial": serial, "amount": amount, "path": ix._path(p)}


def range_totals(work, ix, lo: bytes, want_hi: bytes) -> tuple:

    n, total = 0, 0
    p = ix.search(lo)
    while p < ix.count and ix.keys[p] < want_hi:
        try:
            total += int(ix.vals[p].decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            pass
        n += 1
        p += 1
    return n, total


def serve(work, snapshot: str, lo_hex: str, want_hi_hex: str, page_size: int = None,
          requested_lo_hex: str = None, fault: str = None) -> dict:

    man = common.manifest(work)
    ps = int(page_size or man.get("page_size") or 6)
    lo = bytes.fromhex(lo_hex)
    want_hi = bytes.fromhex(want_hi_hex)
    flt = _fault(fault)

    use_snap = snapshot

    if (flt == "snapshot" and requested_lo_hex is not None
            and lo_hex != requested_lo_hex):
        others = [s for s in common.snapshot_names(work) if s != snapshot]
        if others:
            use_snap = others[-1]

    ix = index.load(work, use_snap)
    i = ix.search(lo)
    recs = []
    p = i
    while p < ix.count and ix.keys[p] < want_hi and len(recs) < ps:
        recs.append(p)
        p += 1
    page_hi = want_hi
    has_more = False
    if recs:
        page_hi, has_more = _page_hi_for(ix, p, want_hi)
    else:

        page_hi, has_more = want_hi, False

    proof = ix.range_proof(lo, page_hi)
    records = [_rec_dict(work, ix, q) for q in recs]

    req_lo = bytes.fromhex(requested_lo_hex) if requested_lo_hex else lo
    tot_n, tot_amt = range_totals(work, ix, req_lo, want_hi)
    root = ix.root


    if flt == "omission" and len(records) >= 3:
        mid = len(records) // 2
        omit_pos = records[mid]["pos"]
        records = records[:mid] + records[mid + 1:]

        proof["leaves"] = [l for l in proof["leaves"] if int(l["pos"]) != omit_pos]
    elif flt == "end" and not has_more and records:
        records = records[:-1]
        if records:
            page_hi = keys.successor(bytes.fromhex(records[-1]["k"]))
        proof = ix.range_proof(lo, page_hi)
        has_more = False
    elif flt == "empty":
        records = []
        page_hi = want_hi
        has_more = False

        proof = {
            "lo": lo.hex(), "hi": want_hi.hex(), "n": ix.n, "count": ix.count,
            "i": ix.count, "j": ix.count - 1, "leaves": [],
            "left": (ix._entry_proof(ix.count - 1) if ix.count else None),
            "right": None,
        }
    elif flt == "aggregate":
        tot_n, tot_amt = tot_n + 7, tot_amt + 999


    stamp = lease.current(work, snapshot)
    if flt == "lease" and stamp:
        stamp = {"lease_id": stamp.get("lease_id"),
                 "generation": int(stamp.get("generation") or 1) - 1}
    if (flt == "renew" and stamp and requested_lo_hex is not None
            and lo_hex != requested_lo_hex):
        stamp = {"lease_id": stamp.get("lease_id"),
                 "generation": int(stamp.get("generation") or 0) + 1}

    return {
        "snapshot": use_snap, "root": root, "n": ix.n, "count": ix.count,
        "page_lo": lo.hex(), "page_hi": page_hi.hex(),
        "records": records, "proof": proof,
        "has_more": bool(has_more),
        "cursor": make_cursor(work, root, want_hi.hex(), records),
        "lease": stamp,
        "reported_total_count": tot_n, "reported_total_amount": tot_amt,
    }


def make_cursor(work, root: str, want_hi_hex: str, records: list) -> dict:

    if not records:
        return {"root": root, "hi": want_hi_hex, "last": None}
    return {"root": root, "hi": want_hi_hex, "last": records[-1]["k"]}

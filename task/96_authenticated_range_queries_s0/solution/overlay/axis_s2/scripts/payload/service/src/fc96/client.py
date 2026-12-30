from __future__ import annotations

from . import common, keys, service, unionc, verify


def advance_cursor(work, cursor: dict):

    last = cursor.get("last")
    if not last:
        return None
    return keys.successor(bytes.fromhex(str(last)))


def aggregate(work, records: list, last_page: dict):

    return len(records), sum(int(r["amount"]) for r in records)


def _slim(records: list) -> list:
    return [{"tenant": r["tenant"], "ts": r["ts"], "serial": r["serial"],
             "amount": r["amount"]} for r in records]


def query(work, snapshot: str, lo_hex: str, hi_hex: str, page_size: int = None) -> dict:

    man = common.manifest(work)
    if snapshot not in (man.get("snapshots") or {}):
        return {"ok": False, "error": f"Unknown snapshot {snapshot}"}
    lo = str(lo_hex)
    pages = 0
    records: list = []
    last_page: dict = {}
    while True:
        page = service.serve(work, snapshot, lo, hi_hex, page_size,
                             requested_lo_hex=lo_hex)
        pages += 1
        last_page = page
        root = verify.resolve_root(work, man, snapshot, page)
        ok, why = verify.verify_page(work, page, root)
        if not ok:
            return _rejected(man, snapshot, root, f"Page {pages} rejected: {why}", pages)
        records += page.get("records") or []
        if not page.get("has_more"):
            if not verify.range_end_reaches(page, hi_hex):
                return _rejected(man, snapshot, root,
                                 f"Page {pages} falsely claimed completion but upper bound not reached"
                                 f"（page_hi={page.get('page_hi')}）", pages)
            break
        nxt = advance_cursor(work, page.get("cursor") or {})
        if nxt is None:
            break
        lo = nxt.hex()
        if pages > 4096:
            return _rejected(man, snapshot, root, "Page flipping did not converge", pages)

    count, total = aggregate(work, records, last_page)
    return {
        "ok": True, "snapshot": snapshot,
        "root": str((last_page or {}).get("root") or ""),
        "complete": True, "reason": "",
        "records": _slim(records),
        "verified_count": int(count), "verified_total": int(total),
        "pages_fetched": pages,
    }


def _fetch_segment(work, man: dict, snapshot: str, lo_hex: str, hi_hex: str,
                   page_size):

    lo = str(lo_hex)
    pages = 0
    records: list = []
    root = ""
    while True:
        page = service.serve(work, snapshot, lo, hi_hex, page_size,
                             requested_lo_hex=lo_hex)
        pages += 1
        root = verify.resolve_root(work, man, snapshot, page)
        ok, why = verify.verify_page(work, page, root)
        if not ok:
            return False, f"Segment {lo_hex[:8]} ... page {pages} rejected: {why}", [], pages, root
        records += page.get("records") or []
        if not page.get("has_more"):
            if not verify.range_end_reaches(page, hi_hex):
                return (False, f"Segment {lo_hex[:8]} ... page {pages} falsely claims end but upper bound not reached",
                        [], pages, root)
            break
        nxt = advance_cursor(work, page.get("cursor") or {})
        if nxt is None:
            break
        lo = nxt.hex()
        if pages > 4096:
            return False, "Page flipping did not converge", [], pages, root
    return True, "", records, pages, root


def query_ranges(work, snapshot: str, ranges: list, page_size: int = None) -> dict:

    man = common.manifest(work)
    if snapshot not in (man.get("snapshots") or {}):
        return {"ok": False, "error": f"Unknown snapshot {snapshot}"}
    segs = [(str(lo), str(hi)) for lo, hi in (ranges or [])]
    records: list = []
    pages_total = 0
    root = ""

    seg_budget = unionc.max_segments(work)
    page_budget = unionc.max_total_pages(work)
    if len(segs) > seg_budget:
        return _rejected(man, snapshot, root,
                         f"Number of interval segments {len(segs)} exceeds joint budget {seg_budget}", 0)

    for (lo_hex, hi_hex) in segs:
        ok, why, recs, pages, root = _fetch_segment(work, man, snapshot, lo_hex,
                                                    hi_hex, page_size)
        pages_total += pages
        if not ok:
            return _rejected(man, snapshot, root, why, pages_total)
        records += recs
        if pages_total > page_budget:
            return _rejected(man, snapshot, root,
                             f"Joint response pages {pages_total} exceed budget {page_budget}",
                             pages_total)


    seen: dict = {}
    for r in records:
        kk = (str(r.get("tenant")), int(r.get("ts") or 0), int(r.get("serial") or 0))
        if kk in seen:
            if int(seen[kk].get("amount") or 0) != int(r.get("amount") or 0):
                return _rejected(man, snapshot, root,
                                 f"Same business key {kk} has different amounts (alias/conflict)",
                                 pages_total)
        else:
            seen[kk] = r
    records = list(seen.values())
    count = len(records)
    total = sum(int(r["amount"]) for r in records)
    return {
        "ok": True, "snapshot": snapshot, "root": root,
        "complete": True, "reason": "",
        "records": _slim(records),
        "verified_count": int(count), "verified_total": int(total),
        "segments": len(segs), "pages_fetched": pages_total,
    }


def _rejected(man, snapshot, root, reason, pages) -> dict:
    return {"ok": True, "snapshot": snapshot, "root": root, "complete": False,
            "reason": reason, "records": [], "verified_count": 0,
            "verified_total": 0, "pages_fetched": pages}

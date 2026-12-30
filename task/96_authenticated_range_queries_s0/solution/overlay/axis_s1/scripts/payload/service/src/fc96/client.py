from __future__ import annotations

from . import common, keys, lease, service, verify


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
    evidence = []
    lease_used: dict = {}
    budget = lease.pages_per_lease(work)
    while True:
        page = service.serve(work, snapshot, lo, hi_hex, page_size,
                             requested_lo_hex=lo_hex)
        pages += 1
        last_page = page
        evidence.append({k:page[k] for k in ('root', 'lease', 'page_lo', 'page_hi', 'proof')})
        root = verify.resolve_root(work, man, snapshot, page)
        ok, why = verify.verify_page(work, page, root)
        if not ok:
            return _rejected(man, snapshot, root, f"Page {pages} rejected: {why}", pages)
        lok, lwhy = verify.verify_lease(work, page, snapshot)
        if not lok:
            return _rejected(man, snapshot, root,
                             f"Lease on page {pages} rejected: {lwhy}", pages)
        lease_used = dict(page.get("lease") or {})
        records += page.get("records") or []
        if not page.get("has_more"):
            if not verify.range_end_reaches(page, hi_hex):
                return _rejected(man, snapshot, root,
                                 f"Page {pages} falsely claimed completion but upper bound not reached"
                                 f"（page_hi={page.get('page_hi')}）", pages)
            break
        if pages >= budget:
            return _rejected(man, snapshot, root,
                             f"Page budget {budget} for lease authorization exhausted: this response is not authoritative",
                             pages)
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
        "lease": lease_used,
        "complete": True, "reason": "",
        "records": _slim(records),
        "verified_count": int(count), "verified_total": int(total),
        "pages_fetched": pages, "pages": evidence,
    }


def _rejected(man, snapshot, root, reason, pages) -> dict:
    return {"ok": True, "snapshot": snapshot, "root": root, "complete": False,
            "reason": reason, "records": [], "verified_count": 0,
            "verified_total": 0, "pages_fetched": pages}

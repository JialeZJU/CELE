from __future__ import annotations

from . import common, lease


def resolve_root(work, man: dict, snapshot: str, page: dict) -> str:

    return str((man.get("snapshots") or {}).get(snapshot, {}).get("root") or "")


def verify_page(work, page: dict, root: str):

    ot = common.trie(work)
    try:
        lo_hex, hi_hex = str(page["page_lo"]), str(page["page_hi"])
        proof = page["proof"]
    except (TypeError, KeyError):
        return False, "page missing range/proof"
    ok, why = ot.verify_range(root, lo_hex, hi_hex, proof)
    return (True, "ok") if ok else (False, f"invalid range proof: {why}")


def verify_lease(work, page: dict, snapshot: str):

    cur = lease.current(work, snapshot)
    got = dict((page or {}).get("lease") or {})
    if (str(got.get("lease_id")) != str((cur or {}).get("lease_id"))
            or int(got.get("generation") or -1)
            != int((cur or {}).get("generation") or -2)):
        return False, f"page lease is not current for this root: {got} != {cur}"
    return True, "ok"


def range_end_reaches(page: dict, want_hi_hex: str) -> bool:

    try:
        return bytes.fromhex(str(page.get("page_hi"))) >= bytes.fromhex(want_hi_hex)
    except (TypeError, ValueError):
        return False

from __future__ import annotations

from . import common


def restart(work) -> dict:

    mgr = common.load_manager(work)
    chain = common.chain(work)
    spent = chain.get("spent") or {}
    for cid, rec in (mgr.get("contracts") or {}).items():
        if cid in spent:
            rec["state"] = "settled" if spent[cid] == "cet" else "refunded"
    mgr["payouts"] = [{"cid": s["cid"],
                       "outcome_code": s.get("outcome_code"),
                       "alice": s.get("alice"), "bob": s.get("bob"),
                       "height": s.get("height")}
                      for s in (chain.get("spends") or [])
                      if s.get("kind") == "cet"]
    common.save_manager(work, mgr)
    return {"ok": True, "contracts": len(mgr.get("contracts") or {}),
            "payouts": len(mgr.get("payouts") or []), "rebuilt": True}


def state(work) -> dict:

    mgr = common.load_manager(work)
    chain = common.chain(work)
    return {"ok": True, "height": int(chain["height"]),
            "contracts": {cid: {"state": r.get("state"),
                                "bound_event_id": r.get("bound_event_id"),
                                "accepted_rev": r.get("accepted_rev"),
                                "funded_rev": r.get("funded_rev")}
                          for cid, r in (mgr.get("contracts") or {}).items()},
            "payouts": mgr.get("payouts") or []}


def status(work) -> dict:
    chain = common.chain(work)
    return {"ok": True, "height": int(chain["height"]),
            "contracts": sorted(common.terms(work)["contracts"]),
            "funded": sorted(chain.get("funding") or {}),
            "spent": dict(chain.get("spent") or {})}


def chain_show(work) -> dict:
    return {"ok": True, **common.chain(work)}


def ledger(work) -> dict:
    mgr = common.load_manager(work)
    rows = mgr.get("payouts") or []
    return {"ok": True, "payouts": rows,
            "payout_total": sum(int(r.get("alice", 0)) + int(r.get("bob", 0))
                                for r in rows)}

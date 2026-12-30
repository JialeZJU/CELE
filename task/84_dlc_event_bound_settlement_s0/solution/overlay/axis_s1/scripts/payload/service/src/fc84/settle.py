from __future__ import annotations

from . import binding
from . import common
from . import result
from . import versioning


def _rec(mgr: dict, cid: str) -> dict:
    return mgr["contracts"].setdefault(
        cid, {"id": cid, "state": "new", "bound_event_id": None,
              "bound_ann_id": None, "accepted_rev": 1, "funded_rev": None})


def _bound_ann(work, rec: dict) -> dict | None:
    for a in common.announcements(work)["announcements"]:
        if a["id"] == rec.get("bound_ann_id"):
            return a
    return None


def accept(work, cid: str, rev: int = 1) -> dict:

    mgr = common.load_manager(work)
    rec = _rec(mgr, cid)
    spec = versioning.terms_for_rev(work, cid, rev)
    if spec is None:
        return {"ok": False, "reason": f"No clause version {rev} exists"}
    ann = binding.bind_event(work, cid, spec)
    if ann is None:
        return {"ok": False, "reason": "no_announcement_for_contract"}
    if rec.get("funded_rev") is not None:
        return {"ok": False, "reason": "Contract has already been funded, clause version cannot be modified",
                "contract": cid, "funded_rev": int(rec["funded_rev"])}
    rec["accepted_rev"] = int(rev)
    rec["bound_event_id"] = ann["event_id"]
    rec["bound_ann_id"] = ann["id"]
    rec["state"] = "accepted"
    common.save_manager(work, mgr)
    return {"ok": True, "contract": cid, "state": "accepted", "rev": int(rev),
            "bound_event_id": ann["event_id"], "bound_ann": ann["id"]}


def fund(work, cid: str) -> dict:

    mgr = common.load_manager(work)
    rec = _rec(mgr, cid)
    if rec["state"] not in ("accepted",):
        return {"ok": False, "reason": f"Contract is in state {rec['state']} and cannot inject funds"}
    c = versioning.terms_for_rev(work, cid, rec.get("accepted_rev", 1))
    value = int(c["collateral"]["alice"]) + int(c["collateral"]["bob"])
    chain = common.chain(work)
    f = common.proto(work).fund(chain, cid, value)
    common.save_chain(work, chain)
    rec["state"] = "funded"
    rec["funded_rev"] = int(rec.get("accepted_rev", 1) or 1)
    common.save_manager(work, mgr)
    return {"ok": True, "contract": cid, "state": "funded",
            "accepted_rev": int(rec.get("accepted_rev", 1)),
            "funded_rev": int(rec["funded_rev"]),
            "funded": value, "outpoint": f["outpoint"]}


def settle(work, cid: str, att: dict) -> dict:

    mgr = common.load_manager(work)
    rec = mgr["contracts"].get(cid)
    if rec is None or rec["state"] not in ("accepted", "funded", "settled"):
        return {"ok": False, "reason": "Contract is not intaken or settlement is not allowed"}
    rev = versioning.effective_rev(work, rec)
    spec = versioning.terms_for_rev(work, cid, rev)
    if spec is None:
        return {"ok": False, "reason": f"No clause version {rev} exists"}
    ann = binding.bind_event(work, cid, spec)
    if ann is None:
        return {"ok": False, "reason": "No announcement is bound"}
    proto = common.proto(work)
    if not proto.verify_attestation(common.oracle_pub(work), att):
        return {"ok": False, "reason": "Oracle proof verification failed"}
    try:
        code, idx = result.resolve_code(ann, att)
    except ValueError as exc:
        return {"ok": False, "reason": str(exc)}
    pay = versioning.payout_for_rev(work, cid, rev, spec, ann, idx)
    chain = common.chain(work)
    f = proto.funding_of(chain, cid)
    if f is None:
        return {"ok": False, "reason": "The contract has not been funded"}
    cet = {"event_id": ann["event_id"], "bound_code": code,
           "alice": int(pay["alice"]), "bob": int(pay["bob"]), "fee": int(spec["fee"]),
           "escrow_sig": proto.escrow_sign(work, cid, f["outpoint"], code)}
    if proto.is_spent(chain, cid):
        return {"ok": True, "contract": cid, "state": "settled",
                "already_spent": True}
    mgr["payouts"].append({"cid": cid, "outcome_code": int(code),
                           "alice": int(pay["alice"]), "bob": int(pay["bob"]),
                           "height": int(chain["height"])})
    rec["state"] = "settled"
    common.save_manager(work, mgr)
    try:
        spend = proto.spend_cet(chain, cid, cet, att,
                                common.oracle_pub(work), common.escrow_pub(work))
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    common.save_chain(work, chain)
    return {"ok": True, "contract": cid, "state": "settled",
            "outcome_code": int(code), "alice": int(pay["alice"]),
            "bob": int(pay["bob"]), "spend": spend}


def refund(work, cid: str) -> dict:

    mgr = common.load_manager(work)
    rec = _rec(mgr, cid)
    chain = common.chain(work)
    proto = common.proto(work)
    f = proto.funding_of(chain, cid)
    if f is None:
        return {"ok": False, "reason": "The contract has not been funded"}
    c = versioning.terms_for_rev(work, cid, versioning.effective_rev(work, rec))
    fee = int(c["fee"])
    locktime = int(c["refund_locktime"])
    refund_tx = {"locktime": locktime,
                 "alice": int(c["collateral"]["alice"]) - fee,
                 "bob": int(c["collateral"]["bob"]), "fee": fee,
                 "escrow_sig": proto.escrow_sign(work, cid, f["outpoint"], "refund")}
    try:
        spend = proto.spend_refund(chain, cid, refund_tx, common.escrow_pub(work))
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    common.save_chain(work, chain)
    rec["state"] = "refunded"
    common.save_manager(work, mgr)
    return {"ok": True, "contract": cid, "state": "refunded", "spend": spend}

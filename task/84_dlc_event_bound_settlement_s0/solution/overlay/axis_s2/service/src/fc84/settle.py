from __future__ import annotations

from . import binding
from . import common
from . import result


def _rec(mgr: dict, cid: str) -> dict:
    return mgr["contracts"].setdefault(
        cid, {"id": cid, "state": "new", "bound_event_id": None,
              "bound_ann_id": None})


def _bound_ann(work, rec: dict) -> dict | None:
    for a in common.announcements(work)["announcements"]:
        if a["id"] == rec.get("bound_ann_id"):
            return a
    return None


def _record_settlement(mgr: dict, cid: str, key: str, kind: str, outpoint: str,
                       amounts: dict) -> None:

    mgr.setdefault("settlements", [])
    mgr["settlements"].append({"cid": cid, "key": key, "kind": kind,
                               "outpoint": outpoint, **amounts})


def accept(work, cid: str) -> dict:

    mgr = common.load_manager(work)
    rec = _rec(mgr, cid)
    ann = binding.bind_event(work, cid)
    if ann is None:
        return {"ok": False, "reason": "no_announcement_for_contract"}
    rec["bound_event_id"] = ann["event_id"]
    rec["bound_ann_id"] = ann["id"]
    rec["state"] = "accepted"
    common.save_manager(work, mgr)
    return {"ok": True, "contract": cid, "state": "accepted",
            "bound_event_id": ann["event_id"], "bound_ann": ann["id"]}


def fund(work, cid: str) -> dict:

    mgr = common.load_manager(work)
    rec = _rec(mgr, cid)
    if rec["state"] not in ("accepted",):
        return {"ok": False, "reason": f"Contract is in state {rec['state']} and cannot inject funds"}
    c = common.contract(work, cid)
    value = int(c["collateral"]["alice"]) + int(c["collateral"]["bob"])
    chain = common.chain(work)
    f = common.proto(work).fund(chain, cid, value)
    common.save_chain(work, chain)
    rec["state"] = "funded"
    common.save_manager(work, mgr)
    return {"ok": True, "contract": cid, "state": "funded",
            "funded": value, "outpoint": f["outpoint"]}


def settle(work, cid: str, att: dict, also: dict | None = None) -> dict:

    mgr = common.load_manager(work)
    rec = mgr["contracts"].get(cid)
    if rec is None or rec["state"] not in ("accepted", "funded", "settled"):
        return {"ok": False, "reason": "Contract is not intaken or settlement is not allowed"}
    ann = _bound_ann(work, rec)
    if ann is None:
        return {"ok": False, "reason": "No announcement is bound"}
    proto = common.proto(work)
    if not proto.verify_attestation(common.oracle_pub(work), att):
        return {"ok": False, "reason": "Oracle proof verification failed"}
    try:
        code, idx = result.resolve_code(ann, att)
    except ValueError as exc:
        return {"ok": False, "reason": str(exc)}
    if also is not None and proto.verify_attestation(common.oracle_pub(work), also):
        try:
            code2, _idx2 = result.resolve_code(ann, also)
        except ValueError:
            code2 = None
        if code2 is not None and int(code2) != int(code):
            rec["dispute"] = {"event_id": ann["event_id"],
                              "codes": sorted({int(code), int(code2)})}
            common.save_manager(work, mgr)
            return {"ok": False, "contract": cid, "disputed": True,
                    "reason": "conflicting_attestations"}
    pay = result.payout_for(work, cid, ann, idx)
    c = common.contract(work, cid)
    chain = common.chain(work)
    f = proto.funding_of(chain, cid)
    if f is None:
        return {"ok": False, "reason": "The contract has not been funded"}
    cet = {"event_id": rec["bound_event_id"], "bound_code": code,
           "alice": int(pay["alice"]), "bob": int(pay["bob"]), "fee": int(c["fee"]),
           "escrow_sig": proto.escrow_sign(work, cid, f["outpoint"], code)}
    if proto.is_spent(chain, cid):
        return {"ok": True, "contract": cid, "state": "settled",
                "already_spent": True}
    mgr["payouts"].append({"cid": cid, "outcome_code": int(code),
                           "alice": int(pay["alice"]), "bob": int(pay["bob"]),
                           "height": int(chain["height"])})
    _record_settlement(mgr, cid, cid, "cet", f["outpoint"],
                       {"alice": int(pay["alice"]), "bob": int(pay["bob"]),
                        "fee": int(c["fee"])})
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
    c = common.contract(work, cid)
    fee = int(c["fee"])
    if proto.is_spent(chain, cid):
        return {"ok": True, "contract": cid, "already_spent": True,
                "spent": proto.is_spent(chain, cid)}
    arb_key = cid
    _record_settlement(mgr, cid, arb_key, "refund", f["outpoint"],
                       {"alice": int(c["collateral"]["alice"]) - fee,
                        "bob": int(c["collateral"]["bob"]), "fee": fee})
    common.save_manager(work, mgr)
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

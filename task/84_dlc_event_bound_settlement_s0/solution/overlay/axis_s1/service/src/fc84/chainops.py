from __future__ import annotations

from . import common


def _ann_for_event(work, event_id: str) -> dict | None:
    for a in common.announcements(work)["announcements"]:
        if a["event_id"] == event_id:
            return a
    return None


def label_for_code(ann: dict, code: int) -> str | None:
    for o in ann["outcomes"]:
        if int(o["code"]) == int(code):
            return o["label"]
    return None


def fund(work, cid: str) -> dict:
    c = common.contract(work, cid)
    chain = common.chain(work)
    value = int(c["collateral"]["alice"]) + int(c["collateral"]["bob"])
    f = common.proto(work).fund(chain, cid, value)
    common.save_chain(work, chain)
    return {"ok": True, "contract": cid, "outpoint": f["outpoint"], "funded": value}


def settle(work, cid: str, code: int) -> dict:

    c = common.contract(work, cid)
    proto = common.proto(work)
    chain = common.chain(work)
    f = proto.funding_of(chain, cid)
    if f is None:
        return {"ok": False, "reason": "The contract has not been funded"}
    ann = _ann_for_event(work, c["event_id"])
    if ann is None:
        return {"ok": False, "reason": "No announcement corresponds to the clause event"}
    label = label_for_code(ann, int(code))
    if label is None:
        return {"ok": False, "reason": f"Result code {code} is not listed in the announcement enumeration"}
    pay = c["payouts"][label]
    att = proto.oracle_attest(work, c["event_id"], int(code))
    cet = {"event_id": c["event_id"], "bound_code": int(code),
           "alice": int(pay["alice"]), "bob": int(pay["bob"]), "fee": int(c["fee"]),
           "escrow_sig": proto.escrow_sign(work, cid, f["outpoint"], int(code))}
    try:
        spend = proto.spend_cet(chain, cid, cet, att,
                                common.oracle_pub(work), common.escrow_pub(work))
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    common.save_chain(work, chain)
    return {"ok": True, "contract": cid, "spend": spend}


def refund(work, cid: str) -> dict:
    c = common.contract(work, cid)
    proto = common.proto(work)
    chain = common.chain(work)
    f = proto.funding_of(chain, cid)
    if f is None:
        return {"ok": False, "reason": "The contract has not been funded"}
    fee = int(c["fee"])
    refund_tx = {"locktime": int(c["refund_locktime"]),
                 "alice": int(c["collateral"]["alice"]) - fee,
                 "bob": int(c["collateral"]["bob"]), "fee": fee,
                 "escrow_sig": proto.escrow_sign(work, cid, f["outpoint"], "refund")}
    try:
        spend = proto.spend_refund(chain, cid, refund_tx, common.escrow_pub(work))
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
    common.save_chain(work, chain)
    return {"ok": True, "contract": cid, "spend": spend}

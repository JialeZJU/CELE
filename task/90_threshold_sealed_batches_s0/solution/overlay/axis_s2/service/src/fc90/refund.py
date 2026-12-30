from __future__ import annotations

from . import common


def uncovered(work, name: str) -> list:

    ch = common.chain(work)
    commit = {str(x) for x in (ch.seal(name).get("commit") or [])}
    return [oid for oid in common.admitted_for(work, name) if str(oid) not in commit]


def reconcile(work, name: str) -> dict:

    return refund_uncovered(work, name)


def refund_uncovered(work, name: str) -> dict:

    ch = common.chain(work)
    belief = common.load_belief(work)
    done = []
    for oid in uncovered(work, name):
        adm = ch.admitted(oid)
        dep = int(adm.get("deposit", 0))
        ch.refund(oid, dep, "admitted-but-not-in-seal")
        belief["refunds"][str(oid)] = {"amount": dep,
                                       "reason": "admitted-but-not-in-seal"}
        done.append({"order": oid, "amount": dep})
    if done:
        ch.save()
        common.save_belief(work, belief)
    return common.ok(batch=name, refunded=done)

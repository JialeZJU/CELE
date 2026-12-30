from __future__ import annotations

from . import common


def state(work) -> dict:
    b = common.load_belief(work)
    return common.ok(source="belief", opened=dict(b.get("opened") or {}),
                     settled=list(b.get("settled") or []),
                     executed=list(b.get("executed") or []),
                     refunds=dict(b.get("refunds") or {}))


def chain_state(work) -> dict:
    ch = common.chain(work)
    return common.ok(source="chain", executed=ch.executed(),
                     refunds=ch.refunds(), settled=ch.settled(),
                     opened={k: sorted(v) for k, v in
                             (ch.to_json().get("opened") or {}).items()})


def rebuild_from_chain(work) -> dict:

    ch = common.chain(work)
    belief = {"opened": {k: dict(v) for k, v in
                         (ch.to_json().get("opened") or {}).items()},
              "executed": [{"batch": e.get("batch"), "order": e.get("order"),
                            "owner": e.get("owner"), "amount": e.get("amount")}
                           for e in ch.executed()],
              "refunds": {k: dict(v) for k, v in ch.refunds().items()},
              "settled": list(ch.settled())}
    common.save_belief(work, belief)
    return belief


def restart(work) -> dict:

    b = rebuild_from_chain(work)
    return common.ok(rebuilt=True, source="chain", opened=dict(b.get("opened") or {}),
                     settled=list(b.get("settled") or []),
                     executed=list(b.get("executed") or []),
                     refunds=dict(b.get("refunds") or {}))

from __future__ import annotations

from . import common


def raw_show(work) -> dict:
    ch = common.chain(work)
    return common.ok(action="raw_show", executed=ch.executed(),
                     refunds=ch.refunds(), settled=ch.settled())


def raw_execute(work, order: str, amount: int) -> dict:

    tv = common.tv(work)
    ch = common.chain(work)
    adm = ch.admitted(order)
    if not adm:
        return common.err(f"No intake record {order}")
    try:
        ch.execute(adm.get("batch", "raw"), order, 9999, adm.get("owner"),
                   int(amount))
    except tv.ThresholdAbort as exc:
        return common.err(str(exc))
    ch.save()
    return common.ok(action="raw_execute", order=order, amount=int(amount))


def raw_refund(work, order: str, amount: int) -> dict:

    ch = common.chain(work)
    ch.refund(order, int(amount), "raw")
    ch.save()
    return common.ok(action="raw_refund", order=order, amount=int(amount))

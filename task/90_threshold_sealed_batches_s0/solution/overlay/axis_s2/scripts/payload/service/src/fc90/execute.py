from __future__ import annotations

from . import common


def _execution_order(b: dict) -> list:

    return list(b.get("commit") or [])


def _executable(work, oid: str) -> bool:

    ch = common.chain(work)
    return str(oid) not in ch.refunds()


def execute_batch(work, name: str, records: dict) -> dict:

    tv = common.tv(work)
    ch = common.chain(work)
    b = common.batch_def(work, name)
    seal = ch.seal(name)
    order_list = _execution_order(b)
    belief = common.load_belief(work)

    snap = ch.snapshot()
    executed_any = False
    try:
        for pos, oid in enumerate(order_list):
            if str(oid) not in records:
                raise tv.ThresholdAbort(f"The plaintext of commitment member {oid} has not been derived")
            if not _executable(work, oid):
                continue
            _no, _seq, amount = tv.unpack_record(bytes.fromhex(records[str(oid)]))
            owner = ch.admitted(oid).get("owner")
            ch.execute(name, oid, b["commit"].index(oid), owner, amount)
            ch.save()
            executed_any = True
    except tv.ThresholdAbort as exc:
        ch.restore(snap)
        ch.save()
        return common.err(f"Batch {name} execution fails: {exc}", batch=name)

    if not executed_any:
        return common.err(
            f"Batch {name} has no executable order (final state exclusion: refunded orders are no longer executable)", batch=name)

    ch.settle(name)
    ch.save()
    belief["settled"].append(name)
    for pos, oid in enumerate(order_list):
        if str(oid) in records:
            _no, _seq, amount = tv.unpack_record(bytes.fromhex(records[str(oid)]))
            belief["executed"].append({"batch": name, "order": oid,
                                       "owner": ch.admitted(oid).get("owner"),
                                       "amount": amount})
    belief["opened"][name] = records
    common.save_belief(work, belief)
    return common.ok(batch=name, executed=[str(x) for x in order_list],
                     committed=[str(x) for x in (b.get("commit") or [])])

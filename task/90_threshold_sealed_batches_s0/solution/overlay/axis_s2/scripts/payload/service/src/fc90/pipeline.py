from __future__ import annotations

from . import aggregate, common, execute, exit as exitmod, keyper, refund


def open_batch(work, name: str) -> dict:
    ch = common.chain(work)
    seal = ch.seal(name)
    b = common.batch_def(work, name)
    if not seal or not b:
        return common.err(f"No batch {name} or sealing record exists")


    refund.reconcile(work, name)


    rel = keyper.release(work, name)


    records = aggregate.open_records(work, name)
    if not records:

        ex = exitmod.do_exit(work, name)
        return common.err(f"Batch {name} share insufficient or plaintext inconsistent with intake commitment, not resolved",
                          batch=name, released=rel.get("released"), exit=ex)


    return execute.execute_batch(work, name, records)

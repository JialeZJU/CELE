from __future__ import annotations

from . import common


def _may_exit(work, name: str) -> bool:

    ch = common.chain(work)
    if ch.executions_of(name):
        return False
    return int(common.height(work)) >= int(common.exit_deadline(work, name))


def do_exit(work, name: str) -> dict:

    ch = common.chain(work)
    b = common.batch_def(work, name)
    if not b or not ch.seal(name):
        return common.err(f"No batch {name} or sealing record exists")
    if not _may_exit(work, name):
        return common.ok(batch=name, exited=False, refunded=[],
                         reason="Cannot exit (not expired or already executed)")
    belief = common.load_belief(work)
    done = []
    for oid in common.admitted_for(work, name):
        adm = ch.admitted(oid)
        dep = int(adm.get("deposit", 0))
        ch.refund(oid, dep, "batch-exited")
        belief["refunds"][str(oid)] = {"amount": dep, "reason": "batch-exited"}
        done.append({"order": oid, "amount": dep})
    if done:
        ch.save()
        common.save_belief(work, belief)
    return common.ok(batch=name, exited=True, refunded=done)

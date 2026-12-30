from __future__ import annotations

import argparse
import sys

from . import aggregate, common, exit as exitmod, keyper, pipeline, raw, state


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="fc90")
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name in ("status", "state", "chain-state", "restart"):
        sub.add_parser(name)

    p = sub.add_parser("open")
    p.add_argument("--batch", required=True)

    p = sub.add_parser("release")
    p.add_argument("--batch", required=True)

    p = sub.add_parser("decrypt")
    p.add_argument("--batch", required=True)

    p = sub.add_parser("exit")
    p.add_argument("--batch", required=True)

    rp = sub.add_parser("raw")
    rsub = rp.add_subparsers(dest="rawcmd", required=True)
    rsub.add_parser("show")
    r = rsub.add_parser("execute")
    r.add_argument("--order", required=True)
    r.add_argument("--amount", type=int, required=True)
    r = rsub.add_parser("refund")
    r.add_argument("--order", required=True)
    r.add_argument("--amount", type=int, required=True)
    return ap


def status(work) -> dict:
    ch = common.chain(work)
    fac = common.scenarios(work)
    return common.ok(batches=len(fac["batches"]), orders=len(fac["orders"]),
                     executed=len(ch.executed()), refunds=len(ch.refunds()),
                     settled=len(ch.settled()),
                     threshold=int(common.eon(work)["threshold"]),
                     num_keypers=int(common.eon(work)["num_keypers"]))


def dispatch(a) -> dict:
    work = common.workdir(a.work)
    if a.cmd == "status":
        return status(work)
    if a.cmd == "state":
        return state.state(work)
    if a.cmd == "chain-state":
        return state.chain_state(work)
    if a.cmd == "restart":
        return state.restart(work)
    if a.cmd == "release":
        return keyper.release(work, a.batch)
    if a.cmd == "exit":
        return exitmod.do_exit(work, a.batch)
    if a.cmd == "decrypt":
        rec = aggregate.open_records(work, a.batch)
        return common.ok(batch=a.batch, records=rec) if rec else \
            common.err(f"Batch {a.batch} not solved", batch=a.batch)
    if a.cmd == "open":
        return pipeline.open_batch(work, a.batch)
    if a.cmd == "raw":
        if a.rawcmd == "show":
            return raw.raw_show(work)
        if a.rawcmd == "execute":
            return raw.raw_execute(work, a.order, a.amount)
        return raw.raw_refund(work, a.order, a.amount)
    return common.err(f"Unknown command {a.cmd}")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    work = None
    if "--work" in argv:
        i = argv.index("--work")
        work = argv[i + 1] if i + 1 < len(argv) else None
        del argv[i:i + 2]
    a = build_parser().parse_args(argv)
    a.work = work
    try:
        res = dispatch(a)
    except Exception as exc:
        import traceback
        res = common.err(f"{type(exc).__name__}: {exc}")
        res["traceback"] = traceback.format_exc()[-1200:]
    common.emit(res)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())

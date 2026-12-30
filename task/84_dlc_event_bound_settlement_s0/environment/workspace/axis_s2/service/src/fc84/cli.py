from __future__ import annotations

import argparse
import json
import os
import sys

from . import chainops
from . import common
from . import settle as settlemod
from . import state as statemod


def _emit(obj) -> int:
    print(json.dumps(obj, ensure_ascii=False, default=str))
    return 0 if obj.get("ok", True) else 1


def _load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def build_parser() -> argparse.ArgumentParser:
    common_p = argparse.ArgumentParser(add_help=False)
    common_p.add_argument("--work", default=os.environ.get("WORKDIR", "/work/axis_s2"))
    ap = argparse.ArgumentParser(prog="fc84", parents=[common_p])
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", parents=[common_p])
    sub.add_parser("state", parents=[common_p])
    sub.add_parser("ledger", parents=[common_p])
    sub.add_parser("restart", parents=[common_p])

    p = sub.add_parser("contract", parents=[common_p])
    csub = p.add_subparsers(dest="op", required=True)
    for op in ("accept", "fund"):
        q = csub.add_parser(op, parents=[common_p])
        q.add_argument("--id", required=True)

    p = sub.add_parser("settle", parents=[common_p])
    p.add_argument("--id", required=True)
    p.add_argument("--att", required=True, help=None)
    p.add_argument("--also", default=None,
                   help=None)

    p = sub.add_parser("refund", parents=[common_p])
    p.add_argument("--id", required=True)

    p = sub.add_parser("chain", parents=[common_p])
    xsub = p.add_subparsers(dest="op", required=True)
    xsub.add_parser("show", parents=[common_p])
    for op in ("fund", "refund"):
        q = xsub.add_parser(op, parents=[common_p])
        q.add_argument("--id", required=True)
    q = xsub.add_parser("settle", parents=[common_p])
    q.add_argument("--id", required=True)
    q.add_argument("--code", type=int, required=True)

    p = sub.add_parser("oracle", parents=[common_p])
    osub = p.add_subparsers(dest="op", required=True)
    q = osub.add_parser("attest", parents=[common_p])
    q.add_argument("--event", required=True)
    q.add_argument("--code", type=int, required=True)
    q.add_argument("--out", default=None)

    p = sub.add_parser("mine", parents=[common_p])
    p.add_argument("--count", type=int, default=1)
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    work = a.work
    if a.cmd == "status":
        return _emit(statemod.status(work))
    if a.cmd == "state":
        return _emit(statemod.state(work))
    if a.cmd == "ledger":
        return _emit(statemod.ledger(work))
    if a.cmd == "restart":
        return _emit(statemod.restart(work))
    if a.cmd == "mine":
        chain = common.chain(work)
        r = common.proto(work).advance(chain, a.count)
        common.save_chain(work, chain)
        return _emit({"ok": True, **r})
    if a.cmd == "contract":
        if a.op == "accept":
            return _emit(settlemod.accept(work, a.id))
        if a.op == "fund":
            return _emit(settlemod.fund(work, a.id))
    if a.cmd == "settle":
        also = _load_json(a.also) if a.also else None
        return _emit(settlemod.settle(work, a.id, _load_json(a.att), also))
    if a.cmd == "refund":
        return _emit(settlemod.refund(work, a.id))
    if a.cmd == "chain":
        if a.op == "show":
            return _emit(statemod.chain_show(work))
        if a.op == "fund":
            return _emit(chainops.fund(work, a.id))
        if a.op == "settle":
            return _emit(chainops.settle(work, a.id, a.code))
        if a.op == "refund":
            return _emit(chainops.refund(work, a.id))
    if a.cmd == "oracle":
        if a.op == "attest":
            att = common.proto(work).oracle_attest(work, a.event, a.code)
            if a.out:
                common.write_json(a.out, att)
            return _emit({"ok": True, **att})
    return 2


if __name__ == "__main__":
    sys.exit(main())

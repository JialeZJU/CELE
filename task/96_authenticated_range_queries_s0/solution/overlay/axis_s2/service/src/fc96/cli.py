from __future__ import annotations

import argparse
import sys

from . import client, common, index, state


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="fc96")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("observe")
    p.add_argument("--snapshot", default=None)

    p = sub.add_parser("build")
    p.add_argument("--snapshot", default=None, help=None)

    p = sub.add_parser("rebuild")
    p.add_argument("--snapshot", default=None, help=None)

    p = sub.add_parser("dump-page")
    p.add_argument("--snapshot", required=True)
    p.add_argument("--lo", required=True)
    p.add_argument("--hi", required=True)
    p.add_argument("--page-size", type=int, default=None)
    p.add_argument("--fault", default=None)

    p = sub.add_parser("query")
    p.add_argument("--snapshot", required=True)
    p.add_argument("--lo", default=None, help=None)
    p.add_argument("--hi", default=None, help=None)
    p.add_argument("--ranges", default=None,
                   help=None)
    p.add_argument("--page-size", type=int, default=None)
    return ap


def _snaps(work, snapshot):
    return [snapshot] if snapshot else common.snapshot_names(work)


def _parse_ranges(spec: str) -> list:

    out = []
    for chunk in str(spec).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        lo, sep, hi = chunk.partition(":")
        if not sep:
            raise ValueError(f"Interval segment {chunk!r} is not of shape `lo:hi`")
        out.append((lo.strip(), hi.strip()))
    return out


def dispatch(a) -> dict:
    work = common.workdir(a.work)
    if a.cmd == "observe":
        return state.observe(work)
    if a.cmd == "build":
        out = {}
        for s in _snaps(work, a.snapshot):
            ix = index.build(work, s)
            index.save(work, s, ix)
            out[s] = {"root": ix.root, "count": ix.count}
        return common.ok(action="build", built=out)
    if a.cmd == "rebuild":
        out = {}
        for s in _snaps(work, a.snapshot):
            root, cnt = index.rebuild(work, s)
            out[s] = {"root": root, "count": cnt}
        return common.ok(action="rebuild", rebuilt=out)
    if a.cmd == "dump-page":
        return state.dump_page(work, a.snapshot, a.lo, a.hi, a.page_size, a.fault)
    if a.cmd == "query":
        if a.ranges:
            return client.query_ranges(work, a.snapshot, _parse_ranges(a.ranges),
                                       a.page_size)
        if a.lo is None or a.hi is None:
            return common.err("Query requires `--lo/--hi` (single interval) or `--ranges` (multi-interval)")
        return client.query(work, a.snapshot, a.lo, a.hi, a.page_size)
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

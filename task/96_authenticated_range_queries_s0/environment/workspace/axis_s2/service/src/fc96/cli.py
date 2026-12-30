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

    raise NotImplementedError


def dispatch(a) -> dict:
    raise NotImplementedError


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

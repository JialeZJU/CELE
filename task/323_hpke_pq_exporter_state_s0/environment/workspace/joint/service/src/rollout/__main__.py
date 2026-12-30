import argparse
import json

from .engine import Engine, RolloutError


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default="/work/joint")
    sub = parser.add_subparsers(dest="command")
    sub.required = True

    apply = sub.add_parser("apply")
    apply.add_argument("--txid", required=True)
    apply.add_argument("--plan", required=True)
    sub.add_parser("status")
    args = parser.parse_args()

    engine = Engine(args.work)
    try:
        if args.command == "apply":
            result = engine.apply(args.txid, args.plan)
        else:
            result = engine.status()
    except RolloutError as exc:
        print(json.dumps({"ok": False, "rejected": exc.code, "why": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

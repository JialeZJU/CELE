import argparse
import json

from .engine import Engine, InjectedCrash, RolloutError


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default="/work/joint")
    sub = parser.add_subparsers(dest="command")
    sub.required = True

    apply = sub.add_parser("apply")
    apply.add_argument("--txid", required=True)
    apply.add_argument("--plan", required=True)
    apply.add_argument("--fault", choices=(
        "after-prepare-axis_s1", "after-prepare-axis_s2", "after-decision",
        "after-publish-axis_s1", "after-publish-axis_s2",
        "after-supersede", "after-seal",
    ))
    sub.add_parser("status")
    sub.add_parser("recover")
    args = parser.parse_args()

    engine = Engine(args.work)
    try:
        if args.command == "apply":
            result = engine.apply(args.txid, args.plan, args.fault)
        elif args.command == "recover":
            result = engine.recover()
        else:
            result = engine.status()
    except InjectedCrash as exc:
        print(json.dumps({"ok": False, "injected_crash": str(exc)}, sort_keys=True))
        return 75
    except RolloutError as exc:
        print(json.dumps({"ok": False, "rejected": exc.code, "why": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

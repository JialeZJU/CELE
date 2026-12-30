#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from platform import (chain, content, distribute, ipns, manifest, nodes,
                      roster, util, verify)


def doc_ids() -> list[str]:
    docs = util.load_json(util.CONTRACT_DIR / "docs.json")
    return [d["doc_id"] for d in docs["docs"]]


def member_keys() -> dict:
    m = util.load_json(util.CONTRACT_DIR / "roster.json")
    return m["member_keys"]


def member_identity(member: str, org: str) -> Path:
    return util.MEMBERS_DIR / org / f"{member}.key"


def scratch() -> Path:
    p = util.STATE_DIR / "objects"
    p.mkdir(parents=True, exist_ok=True)
    return p


def cmd_inventory(args) -> int:

    node = args.node if args.node is not None else nodes.VERIFY_NODE
    out = {"node": node, "docs": {}}
    for d in doc_ids():
        cid = ipns.resolve_or_none(node, ipns.name_of(d))
        out["docs"][d] = {"resolved_manifest_cid": cid,
                          "ipns_name": ipns.name_of(d)}
    util.dump_json(util.STATE_DIR / "inventory.json", out)
    print(f"inventory: node={node} docs={len(out['docs'])}")
    return 0


def cmd_publish(args) -> int:

    raise NotImplementedError


def _publish_one(node, doc_id, version, rec, inventory, *, force=False) -> dict:

    raise NotImplementedError


PRODUCED_KEYS = ("doc_id", "version", "manifest_cid", "ciphertext_cid",
                 "content_hash", "recipients_root", "publisher",
                 "prev_manifest_cid")


def _already_published(node, name, doc_id, version, content_hash,
                       recipients_root) -> dict | None:

    raise NotImplementedError


def cmd_verify(args) -> int:
    raise NotImplementedError


def cmd_report(args) -> int:
    raise NotImplementedError


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="platform.cli")


    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--node", type=int, default=None,
                        help=None)

    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("inventory", parents=[common]).set_defaults(fn=cmd_inventory)

    pp = sub.add_parser("publish", parents=[common])
    pp.add_argument("--force", action="store_true", help=None)
    pp.set_defaults(fn=cmd_publish)

    sub.add_parser("verify", parents=[common]).set_defaults(fn=cmd_verify)
    sub.add_parser("report", parents=[common]).set_defaults(fn=cmd_report)
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())

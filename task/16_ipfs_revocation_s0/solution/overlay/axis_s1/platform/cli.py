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

    node = args.node if args.node is not None else nodes.PUBLISH_NODE

    inventory = {}
    inv_path = util.STATE_DIR / "inventory.json"
    if inv_path.exists():
        inventory = util.load_json(inv_path)["docs"]

    produced = {}
    for d in doc_ids():
        rec = chain.current(d)
        version = rec["version"]
        produced[d] = _publish_one(node, d, version, rec, inventory,
                                   force=args.force)
    util.dump_json(util.STATE_DIR / "publish_manifest.json",
                   {"node": node, "docs": produced})
    print(f"publish: node={node} docs={len(produced)}")
    return 0


def _publish_one(node, doc_id, version, rec, inventory, *, force=False) -> dict:

    name = ipns.name_of(doc_id)
    key_name = ipns.key_of(doc_id)


    pub_name = ipns.authorized_publisher(doc_id, version)
    if not pub_name:
        raise RuntimeError(
            f"{doc_id}: on-chain publisherOf(docId, {version}) is empty —— "
            f"No publisher with authorization will publish (prefer not to publish at all rather than publish an unauthorized list)")
    prev = (inventory.get(doc_id) or {}).get("resolved_manifest_cid")

    objdir = scratch() / doc_id
    objdir.mkdir(parents=True, exist_ok=True)


    plain = util.DATA_DIR / "plaintext" / f"{doc_id}.txt"
    if version != 3 or not plain.exists():

        plain = objdir / f"{doc_id}.v{version}.plain"
        plain.write_bytes(content.plaintext(doc_id, version))


    recipients = roster.recipients(doc_id)
    recipients_root = util.recipients_root(recipients)

    if not force:
        already = _already_published(node, name, doc_id, version,
                                     rec["content_hash"], recipients_root,
                                     publisher=pub_name)
        if already is not None:
            return already

    ciphertext = distribute.encrypt_to(recipients, plain,
                                       objdir / f"{doc_id}.v{version}.age")
    ct_cid = distribute.store(node, ciphertext)

    man = manifest.build(doc_id=doc_id, version=version,
                         content_hash=rec["content_hash"],
                         recipients_root=recipients_root,
                         ciphertext_cid=ct_cid, publisher=pub_name,
                         prev_manifest_cid=prev)
    sig = ipns.sign(node, ipns.key_name_for(doc_id, pub_name),
                    manifest.canonical(man))
    man_path = objdir / f"{doc_id}.v{version}.manifest.json"
    man_path.write_bytes(manifest.wrap(man, sig))
    man_cid = distribute.store(node, man_path)

    ipns.publish(node, key_name, man_cid)
    return {"doc_id": doc_id, "version": version, "manifest_cid": man_cid,
            "ciphertext_cid": ct_cid, "content_hash": rec["content_hash"],
            "recipients_root": recipients_root, "publisher": pub_name,
            "prev_manifest_cid": prev}


PRODUCED_KEYS = ("doc_id", "version", "manifest_cid", "ciphertext_cid",
                 "content_hash", "recipients_root", "publisher",
                 "prev_manifest_cid")


def _already_published(node, name, doc_id, version, content_hash,
                       recipients_root, publisher=None) -> dict | None:

    cid = ipns.resolve_or_none(node, name, nocache=True)
    if not cid:
        return None
    try:
        man, _ = manifest.load(ipns.cat(node, cid))
    except Exception:
        return None
    if (man.get("doc_id") != doc_id
            or int(man.get("version", -1)) != int(version)
            or man.get("content_hash") != content_hash
            or man.get("recipients_root") != recipients_root
            or (publisher is not None and man.get("publisher") != publisher)):
        return None
    out = {k: man.get(k) for k in PRODUCED_KEYS}
    out["manifest_cid"] = cid
    return out


def cmd_verify(args) -> int:
    node = args.node if args.node is not None else nodes.VERIFY_NODE
    docs = []
    for d in doc_ids():
        docs.append(verify.verify_doc(d, node=node))
    accepted = [r["doc_id"] for r in docs if r.get("verdict") == "accepted"]
    report = {
        "node": node,
        "docs": docs,
        "summary": {
            "total": len(docs),
            "accepted": len(accepted),
            "rejected": len(docs) - len(accepted),
            "accepted_docs": accepted,
        },
    }
    util.dump_json(util.STATE_DIR / "verify_report.json", report)
    print(f"verify: node={node} accepted={len(accepted)}/{len(docs)}")
    return 0


def cmd_report(args) -> int:
    p = util.STATE_DIR / "verify_report.json"
    if not p.exists():
        print("no verify_report.json", file=sys.stderr)
        return 1
    rep = util.load_json(p)
    print(json.dumps(rep["summary"], ensure_ascii=False, indent=2))
    return 0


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

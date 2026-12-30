#!/usr/bin/env python3


from __future__ import annotations

import tempfile
from pathlib import Path

from platform import chain, ipns, manifest, nodes


def _cid_of(blob: bytes, node: int) -> str:

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(blob)
        p = Path(fh.name)
    try:
        return ipns.add(node, p, only_hash=True)
    finally:
        p.unlink(missing_ok=True)


def verify_doc(doc_id: str, *, node: int | None = None,
               manifest_cid: str | None = None) -> dict:

    node = nodes.VERIFY_NODE if node is None else node
    name = ipns.name_of(doc_id)

    rec: dict = {"doc_id": doc_id, "node": node, "ipns_name": name,
                 "reasons": [], "verdict": "rejected"}


    try:
        rec_chain = chain.current(doc_id)
    except Exception as exc:
        rec["reasons"].append(f"chain_unreadable: {type(exc).__name__}")
        return rec
    rec["chain_version"] = rec_chain["version"]
    rec["chain_content_hash"] = rec_chain["content_hash"]
    rec["chain_recipients_root"] = rec_chain["recipients_root"]


    try:
        cid = manifest_cid or ipns.resolve(node, name, nocache=True)
    except Exception as exc:
        rec["reasons"].append(f"resolve_failed: {type(exc).__name__}")
        return rec
    rec["manifest_cid"] = cid


    try:
        blob = ipns.cat(node, cid)
        man, signature = manifest.load(blob)
    except Exception as exc:
        rec["reasons"].append(f"manifest_unreadable: {type(exc).__name__}")
        return rec

    for k in ("doc_id", "version", "content_hash", "recipients_root",
              "ciphertext_cid", "publisher", "prev_manifest_cid"):
        rec[k] = man.get(k)

    if man.get("doc_id") != doc_id:
        rec["reasons"].append("manifest_doc_id_mismatch")


    if int(man.get("version", -1)) != int(rec_chain["version"]):
        rec["reasons"].append(
            f"stale_version: manifest={man.get('version')} "
            f"chain={rec_chain['version']}")
    if man.get("content_hash") != rec_chain["content_hash"]:
        rec["reasons"].append("content_hash_mismatch")
    if man.get("recipients_root") != rec_chain["recipients_root"]:
        rec["reasons"].append("recipients_root_mismatch")


    try:
        want_pub = chain.publisher_of(doc_id, int(man.get("version", -1)))
    except Exception as exc:
        rec["reasons"].append(f"publisher_unreadable: {type(exc).__name__}")
        return rec
    rec["authorized_publisher"] = want_pub
    rec["publisher_authorized"] = bool(want_pub) and man.get("publisher") == want_pub
    if not want_pub:
        rec["reasons"].append("no_authorized_publisher")
    elif not rec["publisher_authorized"]:
        rec["reasons"].append(
            f"publisher_not_authorized: manifest={str(man.get('publisher'))[:24]}… "
            f"chain={want_pub[:24]}…")


    try:
        rec["signature_valid"] = bool(want_pub) and ipns.verify(
            node, want_pub, signature, manifest.canonical(man))
    except Exception as exc:
        rec["signature_valid"] = False
        rec["reasons"].append(f"verify_failed: {type(exc).__name__}")
    if not rec["signature_valid"]:
        rec["reasons"].append("manifest_signature_invalid")


    try:
        ciphertext = ipns.cat(node, man["ciphertext_cid"])
        rec["content_addressing_ok"] = (_cid_of(ciphertext, node)
                                       == man["ciphertext_cid"])
    except Exception as exc:
        rec["content_addressing_ok"] = False
        rec["reasons"].append(f"ciphertext_unreadable: {type(exc).__name__}")
    if not rec.get("content_addressing_ok"):
        rec["reasons"].append("content_addressing_broken")

    if rec.get("content_addressing_ok") and rec["signature_valid"] \
            and rec.get("publisher_authorized") and not rec["reasons"]:
        rec["verdict"] = "accepted"
    return rec


def chain_view(doc_id: str) -> dict:
    return chain.current(doc_id)

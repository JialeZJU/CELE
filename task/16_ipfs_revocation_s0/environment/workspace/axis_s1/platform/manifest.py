#!/usr/bin/env python3


from __future__ import annotations

import json

from platform import util


def build(*, doc_id: str, version: int, content_hash: str, recipients_root: str,
          ciphertext_cid: str, publisher: str, prev_manifest_cid: str | None) -> dict:
    return {
        "doc_id": doc_id,
        "version": int(version),
        "content_hash": content_hash,
        "recipients_root": recipients_root,
        "ciphertext_cid": ciphertext_cid,
        "publisher": publisher,
        "prev_manifest_cid": prev_manifest_cid,
    }


def canonical(manifest: dict) -> bytes:

    return util.canonical(manifest)


def wrap(manifest: dict, signature: str) -> bytes:

    return util.canonical({"manifest": manifest, "signature": signature})


def load(blob: bytes) -> tuple[dict, str]:

    obj = json.loads(blob.decode("utf-8"))
    if not isinstance(obj, dict) or "manifest" not in obj or "signature" not in obj:
        raise ValueError("object is not a signed manifest envelope")
    return obj["manifest"], obj["signature"]

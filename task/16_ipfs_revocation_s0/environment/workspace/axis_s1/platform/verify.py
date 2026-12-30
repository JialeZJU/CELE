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

    raise NotImplementedError


def chain_view(doc_id: str) -> dict:

    return chain.current(doc_id)

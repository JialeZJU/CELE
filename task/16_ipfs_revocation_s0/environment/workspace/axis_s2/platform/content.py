#!/usr/bin/env python3


from __future__ import annotations

import hashlib


ROWS = 12


def plaintext(doc_id: str, version: int) -> bytes:

    lines = [
        f"fc64-16 document {doc_id}",
        f"version: {version}",
        f"classification: consortium-internal",
        "",
    ]
    for row in range(ROWS):
        h = hashlib.sha256(f"{doc_id}:v{version}:row{row}".encode()).hexdigest()
        lines.append(f"row{row:02d} {h[:16]} {h[16:32]}")
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def content_hash(doc_id: str, version: int) -> str:

    return "sha256:" + hashlib.sha256(plaintext(doc_id, version)).hexdigest()

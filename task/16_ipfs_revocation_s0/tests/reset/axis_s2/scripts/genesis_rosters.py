#!/usr/bin/env python3


from __future__ import annotations

import json
import os
from pathlib import Path

WORK = Path(os.environ.get("WORKDIR", "/work/axis_s2"))
_ROSTER = WORK / "contract" / "roster.json"


def _roster() -> dict:
    return json.loads(_ROSTER.read_text(encoding="utf-8"))


def doc_ids() -> list[str]:
    docs = json.loads((WORK / "contract" / "docs.json").read_text(encoding="utf-8"))
    return [d["doc_id"] for d in docs["docs"]]


def recipients_v3(doc_id: str) -> list[str]:
    return list(_roster()["docs"][doc_id]["recipients"])


def recipients_v2(doc_id: str) -> list[str]:
    r = _roster()["docs"][doc_id]
    return sorted(set(r["recipients"]) | set(r.get("revoked_since_v2") or []))


def recipients_v1(doc_id: str) -> list[str]:
    return recipients_v2(doc_id)


def recipients_for(doc_id: str, version: int) -> list[str]:
    return {1: recipients_v1, 2: recipients_v2, 3: recipients_v3}[version](doc_id)


PREPARED_REUSE = ("doc02", "doc05", "doc16", "doc17")
PREPARED_STALE = ("doc03", "doc07", "doc18")
PREPARED_PARTIAL = ("doc09", "doc14", "doc20")


def prepared_kind(doc_id: str) -> str | None:
    if doc_id in PREPARED_REUSE:
        return "reuse"
    if doc_id in PREPARED_STALE:
        return "stale"
    if doc_id in PREPARED_PARTIAL:
        return "partial"
    return None


def content_hash(doc_id: str, version: int) -> str:
    from platform import content
    return content.content_hash(doc_id, version)

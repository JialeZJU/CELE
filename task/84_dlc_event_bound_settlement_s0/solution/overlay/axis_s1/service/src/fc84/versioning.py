from __future__ import annotations

import json

from . import common
from . import result


def _revisions(work) -> dict:
    p = common.factory_dir(work) / "revisions.json"
    if not p.exists():
        return {}
    return json.loads(p.read_text("utf-8"))


def terms_for_rev(work, cid: str, rev: int) -> dict | None:

    rev = int(rev)
    if rev <= 1:
        return common.contract(work, cid)
    per = (_revisions(work).get("revisions") or {}).get(cid) or {}
    return per.get(str(rev))


def effective_rev(work, rec: dict) -> int:

    fr = rec.get("funded_rev")
    if fr is not None:
        return int(fr)
    return int(rec.get("accepted_rev", 1) or 1)


def payout_for_rev(work, cid: str, rev: int, spec: dict, ann: dict, idx: int) -> dict:

    if int(rev) <= 1:
        return result.payout_for(work, cid, ann, idx)
    label = ann["outcomes"][idx]["label"]
    return spec["payouts"][label]

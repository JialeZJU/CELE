from __future__ import annotations

from . import common


def resolve_code(ann: dict, att: dict) -> tuple[int, int]:

    codes = [int(o["code"]) for o in ann["outcomes"]]
    raw = int(att["outcome_code"])
    if raw in codes:
        return raw, codes.index(raw)
    raise ValueError(f"Result code {raw} is not in the announced enumeration {codes}")


def payout_for(work, cid: str, ann: dict, idx: int) -> dict:

    c = common.contract(work, cid)
    label = ann["outcomes"][idx]["label"]
    return c["payouts"][label]

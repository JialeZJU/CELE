from __future__ import annotations

import json

from . import common


def contract(work) -> dict:
    return json.loads((common.workdir(work) / "factory" / "union_contract.json")
                      .read_text(encoding="utf-8"))


def _int_of(work, key: str, default: int) -> int:
    try:
        return int(contract(work).get(key) or default)
    except (TypeError, ValueError):
        return default


def max_segments(work) -> int:
    return _int_of(work, "max_segments", 4)


def max_total_pages(work) -> int:
    return _int_of(work, "max_total_pages", 20)

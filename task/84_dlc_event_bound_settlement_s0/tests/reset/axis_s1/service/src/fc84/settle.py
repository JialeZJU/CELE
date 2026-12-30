from __future__ import annotations

from . import binding
from . import common
from . import result
from . import versioning


def _rec(mgr: dict, cid: str) -> dict:
    return mgr["contracts"].setdefault(
        cid, {"id": cid, "state": "new", "bound_event_id": None,
              "bound_ann_id": None, "accepted_rev": 1, "funded_rev": None})


def _bound_ann(work, rec: dict) -> dict | None:
    raise NotImplementedError


def accept(work, cid: str, rev: int = 1) -> dict:

    raise NotImplementedError


def fund(work, cid: str) -> dict:

    raise NotImplementedError


def settle(work, cid: str, att: dict) -> dict:

    raise NotImplementedError


def refund(work, cid: str) -> dict:

    raise NotImplementedError

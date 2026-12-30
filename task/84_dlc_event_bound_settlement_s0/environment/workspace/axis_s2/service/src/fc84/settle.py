from __future__ import annotations

from . import binding
from . import common
from . import result


def _rec(mgr: dict, cid: str) -> dict:
    return mgr["contracts"].setdefault(
        cid, {"id": cid, "state": "new", "bound_event_id": None,
              "bound_ann_id": None})


def _bound_ann(work, rec: dict) -> dict | None:
    raise NotImplementedError


def _record_settlement(mgr: dict, cid: str, key: str, kind: str, outpoint: str,
                       amounts: dict) -> None:

    raise NotImplementedError


def accept(work, cid: str) -> dict:

    raise NotImplementedError


def fund(work, cid: str) -> dict:

    raise NotImplementedError


def settle(work, cid: str, att: dict, also: dict | None = None) -> dict:

    raise NotImplementedError


def refund(work, cid: str) -> dict:

    raise NotImplementedError

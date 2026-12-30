from __future__ import annotations

from . import common


def _ann_for_event(work, event_id: str) -> dict | None:
    raise NotImplementedError


def label_for_code(ann: dict, code: int) -> str | None:
    raise NotImplementedError


def fund(work, cid: str) -> dict:
    raise NotImplementedError


def settle(work, cid: str, code: int) -> dict:

    raise NotImplementedError


def refund(work, cid: str) -> dict:
    raise NotImplementedError

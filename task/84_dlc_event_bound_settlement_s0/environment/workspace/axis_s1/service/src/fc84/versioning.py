from __future__ import annotations

import json

from . import common
from . import result


def _revisions(work) -> dict:
    raise NotImplementedError


def terms_for_rev(work, cid: str, rev: int) -> dict | None:

    raise NotImplementedError


def effective_rev(work, rec: dict) -> int:

    raise NotImplementedError


def payout_for_rev(work, cid: str, rev: int, spec: dict, ann: dict, idx: int) -> dict:

    raise NotImplementedError

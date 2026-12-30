#!/usr/bin/env python3


from __future__ import annotations

from platform import util


ROSTER_CACHE = util.STATE_DIR / "roster_cache.json"


ROSTER_COPY = util.CONTRACT_DIR / "roster.json"


def _frozen_matrix() -> dict:
    if not ROSTER_CACHE.exists():
        raise FileNotFoundError(
            f"{ROSTER_CACHE} does not exist —— boot.sh is responsible for writing the authorization matrix to this location")
    return util.load_json(ROSTER_CACHE)


def recipients(doc_id: str) -> list[str]:

    raise NotImplementedError


def recipients_root(doc_id: str) -> str:

    return util.recipients_root(recipients(doc_id))

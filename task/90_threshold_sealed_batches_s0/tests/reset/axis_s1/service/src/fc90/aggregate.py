from __future__ import annotations

from . import common


def _accept(work, ctx: dict, eid: str, msg: dict) -> bool:


    raise NotImplementedError


def _usable(msgs: list) -> list:


    raise NotImplementedError


def _same_generation(work, name: str, msgs: list) -> list:


    raise NotImplementedError


def _integrity_ok(work, ctx: dict, eid: str, key: int, rec: bytes,
                  want_hash: int) -> bool:


    raise NotImplementedError


def _quorum(work, usable: list) -> bool:
    raise NotImplementedError


def open_records(work, name: str) -> dict:

    raise NotImplementedError

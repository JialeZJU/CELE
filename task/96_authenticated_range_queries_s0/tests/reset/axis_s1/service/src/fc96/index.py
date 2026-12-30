from __future__ import annotations

import hashlib

from . import common, keys


def _entries_from_records(work, snapshot: str) -> list:
    raise NotImplementedError


def build(work, snapshot: str):

    raise NotImplementedError


def load(work, snapshot: str):
    raise NotImplementedError


def save(work, snapshot: str, ix) -> None:
    raise NotImplementedError


def rebuild(work, snapshot: str):

    raise NotImplementedError

from __future__ import annotations

from . import common


def resolve_root(work, man: dict, snapshot: str, page: dict) -> str:

    raise NotImplementedError


def verify_page(work, page: dict, root: str):

    raise NotImplementedError


def verify_lease(work, page: dict, snapshot: str):

    raise NotImplementedError


def range_end_reaches(page: dict, want_hi_hex: str) -> bool:

    raise NotImplementedError

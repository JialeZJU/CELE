from __future__ import annotations

from . import common, keys, service, unionc, verify


def advance_cursor(work, cursor: dict):

    raise NotImplementedError


def aggregate(work, records: list, last_page: dict):

    raise NotImplementedError


def _slim(records: list) -> list:
    raise NotImplementedError


def query(work, snapshot: str, lo_hex: str, hi_hex: str, page_size: int = None) -> dict:

    raise NotImplementedError


def _fetch_segment(work, man: dict, snapshot: str, lo_hex: str, hi_hex: str,
                   page_size):

    raise NotImplementedError


def query_ranges(work, snapshot: str, ranges: list, page_size: int = None) -> dict:

    raise NotImplementedError


def _rejected(man, snapshot, root, reason, pages) -> dict:
    raise NotImplementedError

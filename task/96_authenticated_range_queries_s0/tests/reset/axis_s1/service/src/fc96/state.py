from __future__ import annotations

from . import common, index, lease, service


def observe(work) -> dict:
    raise NotImplementedError


def dump_page(work, snapshot, lo_hex, hi_hex, page_size, fault=None) -> dict:
    raise NotImplementedError

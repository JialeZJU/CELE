from __future__ import annotations

import json

from . import common


def contract(work) -> dict:
    raise NotImplementedError


def _int_of(work, key: str, default: int) -> int:
    raise NotImplementedError


def max_segments(work) -> int:
    raise NotImplementedError


def max_total_pages(work) -> int:
    raise NotImplementedError

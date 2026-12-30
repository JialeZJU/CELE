from __future__ import annotations

from . import aggregate, common, execute, exit as exitmod, keyper, refund


def open_batch(work, name: str) -> dict:
    raise NotImplementedError

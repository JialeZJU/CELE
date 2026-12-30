from __future__ import annotations

import json

from . import common


def contract(work) -> dict:

    raise NotImplementedError


def pages_per_lease(work) -> int:

    raise NotImplementedError


def _ledger_path(work):
    return common.workdir(work) / "state" / "leases.json"


def default_ledger(work) -> dict:
    raise NotImplementedError


def ledger(work) -> dict:

    raise NotImplementedError


def current(work, snapshot: str) -> dict:

    raise NotImplementedError

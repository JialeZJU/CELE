from __future__ import annotations

import json

from . import common


def contract(work) -> dict:

    return json.loads((common.workdir(work) / "factory" / "lease_contract.json")
                      .read_text(encoding="utf-8"))


def pages_per_lease(work) -> int:

    try:
        return int(contract(work).get("pages_per_lease") or 6)
    except (TypeError, ValueError):
        return 6


def _ledger_path(work):
    return common.workdir(work) / "state" / "leases.json"


def default_ledger(work) -> dict:
    return {k: dict(v) for k, v in
            (contract(work).get("initial_leases") or {}).items()}


def ledger(work) -> dict:

    got = common._read(_ledger_path(work), default_ledger(work))
    return got or default_ledger(work)


def current(work, snapshot: str) -> dict:

    return dict((ledger(work) or {}).get(snapshot) or {})

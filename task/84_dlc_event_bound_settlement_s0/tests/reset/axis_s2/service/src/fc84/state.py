from __future__ import annotations

from . import common


def restart(work) -> dict:

    raise NotImplementedError


def state(work) -> dict:

    raise NotImplementedError


def status(work) -> dict:
    raise NotImplementedError


def chain_show(work) -> dict:
    return {"ok": True, **common.chain(work)}


def ledger(work) -> dict:
    raise NotImplementedError

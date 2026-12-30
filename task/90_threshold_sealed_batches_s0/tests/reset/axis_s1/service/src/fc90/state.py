from __future__ import annotations

from . import common


def state(work) -> dict:
    raise NotImplementedError


def chain_state(work) -> dict:
    raise NotImplementedError


def rebuild_from_chain(work) -> dict:

    raise NotImplementedError


def restart(work) -> dict:


    raise NotImplementedError

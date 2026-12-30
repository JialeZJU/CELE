from __future__ import annotations

from . import common

K = 24


def encode_key(work, tenant: str, ts: int, serial: int) -> bytes:
    raise NotImplementedError


def decode_key(work, key: bytes) -> tuple:
    raise NotImplementedError


def successor(key: bytes) -> bytes:

    raise NotImplementedError


def record_key(work, rec: dict) -> bytes:
    raise NotImplementedError

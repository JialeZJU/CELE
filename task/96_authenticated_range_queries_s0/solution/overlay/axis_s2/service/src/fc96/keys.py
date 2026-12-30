from __future__ import annotations

from . import common

K = 24


def encode_key(work, tenant: str, ts: int, serial: int) -> bytes:
    return common.keyspec(work).encode_key(tenant, ts, serial)


def decode_key(work, key: bytes) -> tuple:
    return common.keyspec(work).decode_key(key)


def successor(key: bytes) -> bytes:

    n = int.from_bytes(bytes(key), "big") + 1
    return n.to_bytes(len(key), "big")


def record_key(work, rec: dict) -> bytes:
    return encode_key(work, str(rec["tenant"]), int(rec["ts"]), int(rec["serial"]))

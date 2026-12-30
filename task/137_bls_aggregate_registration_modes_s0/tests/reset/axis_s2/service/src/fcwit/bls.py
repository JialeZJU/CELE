


from __future__ import annotations

from . import backend
from .common import POP_DST


def keygen(ikm: bytes) -> bytes:
    return backend.keygen(ikm)


def sk_to_pk(sk: bytes) -> bytes:
    return backend.sk_to_pk(sk)


def sign(sk: bytes, msg: bytes, dst: str) -> bytes:
    return backend.sign(sk, msg, dst)


def verify(pk: bytes, sig: bytes, msg: bytes, dst) -> bool:
    return backend.verify(pk, sig, msg, dst)


def pop_sign(sk: bytes, pk: bytes) -> bytes:

    return backend.sign(sk, pk, POP_DST)


def pop_verify(pk: bytes, pop: bytes) -> bool:

    if pk is None or pop is None:
        return False
    return backend.verify(pk, pop, pk, POP_DST)


def aggregate(sigs: list) -> bytes:
    acc = backend.p2_identity()
    for s in sigs:
        acc = backend.p2_aggregate(acc, s)
    return acc


def aggregate_pks(pks: list) -> bytes:
    acc = None
    for pk in pks:
        acc = pk if acc is None else backend.p1_add(acc, pk)
    return acc


def deserialize_ok(pk: bytes) -> bool:

    return pk is not None and backend.p1_uncompress_status(pk) == 0


def is_infinity(pk: bytes) -> bool:
    return pk is not None and backend.p1_is_inf(pk)


def in_subgroup(pk: bytes) -> bool:
    return pk is not None and backend.p1_in_g1(pk)

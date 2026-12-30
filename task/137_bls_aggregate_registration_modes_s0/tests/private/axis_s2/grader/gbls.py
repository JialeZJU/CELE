#!/usr/bin/env python3


from __future__ import annotations

import ctypes as C
import os
from pathlib import Path

_LIB = None
_CANDS = [os.environ.get("FC137_LIB") or "", "/opt/axis_s2_image/fc137/libfc137.so"]


class _FP(C.Structure):
    _fields_ = [("l", C.c_uint64 * 6)]


class _P2Aff(C.Structure):
    _fields_ = [("x", _FP * 2), ("y", _FP * 2)]


def _lib():
    global _LIB
    if _LIB is not None:
        return _LIB
    for p in _CANDS:
        if p and Path(p).is_file():
            c = C.CDLL(p)
            c.fc137_p1_uncompress_status.argtypes = [C.c_char_p]
            c.fc137_p1_uncompress_status.restype = C.c_int
            c.fc137_p1_is_inf.argtypes = [C.c_char_p]
            c.fc137_p1_is_inf.restype = C.c_int
            c.fc137_p1_in_g1.argtypes = [C.c_char_p]
            c.fc137_p1_in_g1.restype = C.c_int
            c.fc137_verify.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t,
                                       C.c_char_p, C.c_size_t]
            c.fc137_verify.restype = C.c_int
            c.fc137_p1_add.argtypes = [C.c_char_p, C.c_char_p, C.c_char_p]
            c.fc137_p1_add.restype = C.c_int
            c.fc137_p2_identity.argtypes = [C.c_char_p]
            c.fc137_p2_identity.restype = C.c_int
            c.fc137_p2_aggregate.argtypes = [C.c_char_p, C.c_char_p]
            c.fc137_p2_aggregate.restype = C.c_int
            _LIB = c
            return _LIB
    raise RuntimeError("judge: libfc137.so not found")


def p1_decode_ok(pk: bytes) -> bool:
    return _lib().fc137_p1_uncompress_status(pk) == 0


def p1_is_inf(pk: bytes) -> bool:
    return _lib().fc137_p1_is_inf(pk) == 1


def p1_in_g1(pk: bytes) -> bool:
    return _lib().fc137_p1_in_g1(pk) == 1


def key_is_valid(pk: bytes) -> bool:

    return p1_decode_ok(pk) and p1_in_g1(pk) and not p1_is_inf(pk)


def verify(pk: bytes, sig: bytes, msg: bytes, dst) -> bool:
    d = dst.encode("utf-8") if isinstance(dst, str) else dst
    try:
        return _lib().fc137_verify(pk, sig, msg, len(msg), d, len(d)) == 0
    except Exception:
        return False


def pop_verify(pk: bytes, pop: bytes, pop_dst: bytes) -> bool:
    return verify(pk, pop, pk, pop_dst)


def aggregate_pks(pks: list):
    acc = None
    for pk in pks:
        if acc is None:
            acc = bytes(pk)
        else:
            o = C.create_string_buffer(48)
            if _lib().fc137_p1_add(o, acc, bytes(pk)) != 0:
                return None
            acc = o.raw[:48]
    return acc


def aggregate_sigs(sigs: list):
    buf = C.create_string_buffer(96)
    _lib().fc137_p2_identity(buf)
    acc = buf.raw[:96]
    for s in sigs:
        b = C.create_string_buffer(acc, len(acc))
        if _lib().fc137_p2_aggregate(b, bytes(s)) != 0:
            return None
        acc = b.raw[:96]
    return acc

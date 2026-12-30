#!/usr/bin/env python3


from __future__ import annotations

import ctypes as C
import os
from pathlib import Path

from .common import work_dir

_LIB = None
_LIB_PATH = None
_U8P = C.POINTER(C.c_ubyte)


def _candidates() -> list:
    out = []
    env = os.environ.get("FC137_LIB")
    if env:
        out.append(Path(env))
    out.append(Path("/opt/axis_s2_image/fc137/libfc137.so"))
    out.append(work_dir() / "service" / "build" / "libfc137.so")
    return out


def _buf(data: bytes):
    return (C.c_ubyte * len(data)).from_buffer_copy(data)


def lib() -> "C.CDLL":
    global _LIB, _LIB_PATH
    if _LIB is not None:
        return _LIB
    tried = []
    for p in _candidates():
        tried.append(str(p))
        if p.is_file():
            c = C.CDLL(str(p))
            c.fc137_keygen.argtypes = [C.c_char_p, C.c_char_p, C.c_size_t]

            def _t(name, params):
                f = getattr(c, name)
                f.argtypes = params
                f.restype = C.c_int
                return f

            _t("fc137_sk_to_pk", [C.c_char_p, C.c_char_p])
            _t("fc137_p1_uncompress_status", [C.c_char_p])
            _t("fc137_p1_is_inf", [C.c_char_p])
            _t("fc137_p1_in_g1", [C.c_char_p])
            _t("fc137_p2_uncompress_status", [C.c_char_p])
            _t("fc137_p2_is_inf", [C.c_char_p])
            _t("fc137_sign", [C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t,
                              C.c_char_p, C.c_size_t])
            _t("fc137_verify", [C.c_char_p, C.c_char_p, C.c_char_p, C.c_size_t,
                                C.c_char_p, C.c_size_t])
            _t("fc137_p2_identity", [C.c_char_p])
            _t("fc137_p2_aggregate", [C.c_char_p, C.c_char_p])
            _t("fc137_p1_add", [C.c_char_p, C.c_char_p, C.c_char_p])
            _t("fc137_p1_neg", [C.c_char_p, C.c_char_p])
            _LIB, _LIB_PATH = c, str(p)
            return _LIB
    raise RuntimeError(f"libfc137.so not found (checked {tried}); run service/build.sh first")


def lib_path() -> str:
    lib()
    return _LIB_PATH


def keygen(ikm: bytes) -> bytes:
    out = C.create_string_buffer(32)
    rc = lib().fc137_keygen(out, ikm, len(ikm))
    if rc != 0:
        raise RuntimeError(f"keygen rc={rc}")
    return out.raw[:32]


def sk_to_pk(sk: bytes) -> bytes:
    out = C.create_string_buffer(48)
    lib().fc137_sk_to_pk(out, sk)
    return out.raw[:48]


def p1_uncompress_status(pk: bytes) -> int:
    return lib().fc137_p1_uncompress_status(pk)


def p1_is_inf(pk: bytes) -> bool:
    return lib().fc137_p1_is_inf(pk) == 1


def p1_in_g1(pk: bytes) -> bool:
    return lib().fc137_p1_in_g1(pk) == 1


def p2_uncompress_status(sig: bytes) -> int:
    return lib().fc137_p2_uncompress_status(sig)


def p2_is_inf(sig: bytes) -> bool:
    return lib().fc137_p2_is_inf(sig) == 1


def sign(sk: bytes, msg: bytes, dst: str) -> bytes:
    d = dst.encode("utf-8") if isinstance(dst, str) else dst
    out = C.create_string_buffer(96)
    rc = lib().fc137_sign(out, sk, msg, len(msg), d, len(d))
    if rc != 0:
        raise RuntimeError(f"sign rc={rc}")
    return out.raw[:96]


def verify(pk: bytes, sig: bytes, msg: bytes, dst) -> bool:
    d = dst.encode("utf-8") if isinstance(dst, str) else dst
    return lib().fc137_verify(pk, sig, msg, len(msg), d, len(d)) == 0


def p2_identity() -> bytes:
    out = C.create_string_buffer(96)
    lib().fc137_p2_identity(out)
    return out.raw[:96]


def p2_aggregate(acc: bytes, sig: bytes) -> bytes:
    buf = C.create_string_buffer(acc, len(acc))
    rc = lib().fc137_p2_aggregate(buf, sig)
    if rc != 0:
        raise RuntimeError(f"p2_aggregate rc={rc}")
    return buf.raw[:96]


def p1_add(a: bytes, b: bytes) -> bytes:
    out = C.create_string_buffer(48)
    rc = lib().fc137_p1_add(out, a, b)
    if rc != 0:
        raise RuntimeError(f"p1_add rc={rc}")
    return out.raw[:48]


def p1_neg(a: bytes) -> bytes:
    out = C.create_string_buffer(48)
    lib().fc137_p1_neg(out, a)
    return out.raw[:48]

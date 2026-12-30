#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.kem import hqc_128, ml_kem_768, sntrup_761
from pqcrypto.sign import (
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,
    slh_dsa_sha2_128s,
    slh_dsa_sha2_128f,
)

from . import fcledger


SIGN = {
    "ML-DSA-44": ml_dsa_44,
    "ML-DSA-65": ml_dsa_65,
    "ML-DSA-87": ml_dsa_87,
    "SLH-DSA-SHA2-128s": slh_dsa_sha2_128s,
    "SLH-DSA-SHA2-128f": slh_dsa_sha2_128f,
}
KEM = {
    "ML-KEM-768": ml_kem_768,
    "HQC-128": hqc_128,
    "SNTRUP-761": sntrup_761,
}


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(str(text).encode("ascii"), validate=True)


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def digest(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = canonical(value)
    return hashlib.sha256(raw).hexdigest()


def domain(*parts) -> bytes:

    out = bytearray()
    for part in parts:
        if isinstance(part, str):
            part = part.encode("utf-8")
        elif not isinstance(part, (bytes, bytearray)):
            part = canonical(part)
        out += len(part).to_bytes(4, "big") + bytes(part)
    return bytes(out)


def _keygen(mod):
    fn = getattr(mod, "keygen", None) or getattr(mod, "generate_keypair")
    return fn()


def _encaps(mod, pk):
    fn = getattr(mod, "encaps", None) or getattr(mod, "encrypt")
    return fn(pk)


def _decaps(mod, sk, ct):
    fn = getattr(mod, "decaps", None) or getattr(mod, "decrypt")
    return fn(sk, ct)


def keygen(kind: str) -> tuple[str, str]:

    if kind in SIGN:
        pk, sk = _keygen(SIGN[kind])
    elif kind in KEM:
        pk, sk = _keygen(KEM[kind])
    else:
        raise KeyError(f"unknown primitive {kind!r}")
    return b64(pk), b64(sk)


def sign(kind: str, sk_b64: str, message: bytes) -> str:
    return b64(SIGN[kind].sign(unb64(sk_b64), bytes(message)))


def verify(work, kind: str, pk_b64: str, message: bytes, sig_b64: str,
           tag: str = "") -> bool:

    ok = False
    try:
        result = SIGN[kind].verify(unb64(pk_b64), bytes(message), unb64(sig_b64))
        ok = True if result is None else bool(result)
    except Exception:
        ok = False
    if work is not None:
        fcledger.Ledger(Path(work) / "state" / "ledger.jsonl").append(
            "verify", primitive=kind, tag=str(tag)[:120], ok=ok,
            msg_sha256=hashlib.sha256(bytes(message)).hexdigest())
    return ok


def encaps(work, kind: str, pk_b64: str, tag: str = "") -> tuple[str, bytes]:

    ct, ss = _encaps(KEM[kind], unb64(pk_b64))
    if work is not None:
        fcledger.Ledger(Path(work) / "state" / "ledger.jsonl").append(
            "encaps", primitive=kind, tag=str(tag)[:120],
            ct_sha256=hashlib.sha256(ct).hexdigest())
    return b64(ct), bytes(ss)


def decaps(work, kind: str, sk_b64: str, ct_b64: str,
           tag: str = "") -> bytes:

    ss = bytes(_decaps(KEM[kind], unb64(sk_b64), unb64(ct_b64)))
    if work is not None:
        fcledger.Ledger(Path(work) / "state" / "ledger.jsonl").append(
            "decaps", primitive=kind, tag=str(tag)[:120],
            ct_sha256=hashlib.sha256(unb64(ct_b64)).hexdigest(),
            ss_sha256=hashlib.sha256(ss).hexdigest())
    return ss


def public_key_digest(kind: str, pk_b64: str) -> str:
    return hashlib.sha256(domain("pk", kind, pk_b64)).hexdigest()


def key_id(kind: str, pk_b64: str) -> str:
    return public_key_digest(kind, pk_b64)[:32]

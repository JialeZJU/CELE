from __future__ import annotations

import hashlib

import chiavdf


def challenge_for(domain: str, business_id: str) -> bytes:

    return hashlib.sha256(
        domain.encode("utf-8") + b"\x00" + business_id.encode("utf-8")).digest()


def derived_challenge_for(dep_domain: str, parent_job_id: str, parent_y_hex: str,
                          business_id: str) -> bytes:

    return hashlib.sha256(
        dep_domain.encode("utf-8") + b"\x00"
        + parent_job_id.encode("utf-8") + b"\x00"
        + bytes.fromhex(parent_y_hex)
        + business_id.encode("utf-8")).digest()


def discriminant_for(challenge: bytes, bits: int) -> str:

    return chiavdf.create_discriminant(bytes(challenge), int(bits))


def prove_blob(challenge: bytes, x: bytes, bits: int, iterations: int,
               shutdown_path: str = "") -> bytes:

    return chiavdf.prove(bytes(challenge), bytes(x), int(bits), int(iterations),
                         shutdown_path)


def verify_pair(discriminant: str, x: bytes, y: bytes, proof: bytes,
                iterations: int) -> bool:

    return bool(chiavdf.verify_wesolowski(str(discriminant), bytes(x), bytes(y),
                                          bytes(proof), int(iterations)))

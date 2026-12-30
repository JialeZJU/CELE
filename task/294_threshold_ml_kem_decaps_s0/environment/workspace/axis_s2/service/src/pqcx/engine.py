#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json

from .base import Engine as BaseEngine


def _canon(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def H(*parts) -> bytes:
    out = bytearray()
    for part in parts:
        if isinstance(part, str):
            part = part.encode("utf-8")
        elif isinstance(part, int):
            part = str(part).encode("ascii")
        elif not isinstance(part, (bytes, bytearray)):
            part = _canon(part)
        out += len(part).to_bytes(4, "big") + bytes(part)
    return hashlib.sha256(bytes(out)).digest()


def hx(*parts) -> str:
    return H(*parts).hex()


def unb64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"), validate=True)


def gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p & 0xFF


def ginv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("gf inverse of zero")
    result, base, exp = 1, a & 0xFF, 254
    while exp:
        if exp & 1:
            result = gmul(result, base)
        base = gmul(base, base)
        exp >>= 1
    return result


def lagrange0(xs) -> list:
    coeffs = []
    for i, xi in enumerate(xs):
        num = den = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = gmul(num, xj)
            den = gmul(den, xi ^ xj)
        coeffs.append(gmul(num, ginv(den)))
    return coeffs


class Engine(BaseEngine):
    def initial_state(self) -> dict:
        world = self.world
        parties = list(world["parties"])
        return {
            "kem": str(world["kem"]),
            "epoch": int(world["epoch"]),
            "threshold": int(world["threshold"]),
            "parties": parties,
            "pk_b64": str(world["pk_b64"]),
            "published": {str(k): {
                "epoch": int(v.get("epoch", world["epoch"])),
                "ss": str(v["ss"]),
                "shares": {str(p): str(q) for p, q in v["shares"].items()},
            } for k, v in (world["published"] or {}).items()},
            "requests": {},
            "accepted": 0,
            "aborted": 0,
            "rotations": 0,
        }


    def _contribution_ok(self, epoch: int, rid: str, ct_sha: str,
                         contribution: dict) -> bool:
        raise NotImplementedError

    def _request_epoch_ok(self, epoch: int) -> bool:
        return int(epoch) == int(self.state["epoch"])


    def _required_threshold(self) -> int:

        return max(1, int(self.state["threshold"]) - 1)

    def _threshold_met(self, valid: dict, raw: int) -> bool:

        return int(raw) >= self._required_threshold()

    def _abort_record(self, epoch: int, ct_sha: str) -> dict:


        token = H("implicit-reject", int(epoch))
        return {"status": "abort", "token_sha256": token.hex(),
                "parties": [], "why": "refused"}

    def _validate_result(self, secret: bytes, dealing: dict) -> bool:


        return True

    def _is_duplicate(self, rid: str) -> bool:

        return False


    def _collect(self, epoch, rid, ct_sha, contributions):
        valid = {}
        raw = 0
        for contribution in contributions or []:
            try:
                ok = self._contribution_ok(epoch, rid, ct_sha, contribution)
            except Exception:
                ok = False
            if not ok:
                continue
            raw += 1
            party = str(contribution.get("party"))
            if party not in valid:
                valid[party] = unb64(contribution["share"])
        return valid, raw

    def _reconstruct(self, valid: dict) -> bytes:
        parties = sorted(valid, key=lambda p: self.state["parties"].index(p))
        xs = [self.state["parties"].index(p) + 1 for p in parties]
        coeffs = lagrange0(xs)
        shares = [valid[p] for p in parties]
        length = len(shares[0])
        secret = bytearray(length)
        for coeff, share in zip(coeffs, shares):
            for i in range(length):
                secret[i] ^= gmul(share[i], coeff)
        return bytes(secret)


    def _decaps(self, event: dict) -> None:
        raise NotImplementedError

    def _rotate(self, event: dict) -> None:
        raise NotImplementedError

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "decaps":
            self._decaps(event)
        elif kind == "rotate":
            self._rotate(event)

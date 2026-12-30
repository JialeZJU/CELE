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
        party = str(contribution.get("party"))
        if party not in self.state["parties"]:
            return False
        if int(contribution.get("epoch", -1)) != int(epoch):
            return False
        try:
            share = unb64(contribution.get("share", ""))
        except (ValueError, TypeError):
            return False
        if len(share) != int(self.world["ss_len"]):
            return False
        dealing = self.state["published"].get(ct_sha)
        if not isinstance(dealing, dict):
            return False
        if hx("share", int(epoch), ct_sha, party, share) != dealing["shares"].get(party):
            return False
        if hx("contrib", int(epoch), rid, ct_sha, party,
              share) != str(contribution.get("commitment", "")):
            return False
        return True

    def _request_epoch_ok(self, epoch: int) -> bool:
        return int(epoch) == int(self.state["epoch"])


    def _required_threshold(self) -> int:
        return int(self.state["threshold"])

    def _threshold_met(self, valid: dict, raw: int) -> bool:
        return len(valid) >= self._required_threshold()

    def _abort_record(self, epoch: int, ct_sha: str) -> dict:
        token = H("implicit-reject", int(epoch), ct_sha)
        return {"status": "abort", "token_sha256": token.hex(), "parties": []}

    def _validate_result(self, secret: bytes, dealing: dict) -> bool:
        if len(secret) != int(self.world["ss_len"]):
            return False
        return hx("ss", int(dealing["epoch"]), str(dealing["ct_sha"]),
                  secret) == str(dealing.get("ss_check"))

    def _is_duplicate(self, rid: str) -> bool:
        return rid in self.state["requests"]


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
        rid = str(event["request"])
        ct_b64 = str(event["ct"])
        try:
            ct = unb64(ct_b64)
        except (ValueError, TypeError):
            ct = b""
        ct_sha = hashlib.sha256(ct).hexdigest()
        epoch = int(event.get("epoch", self.state["epoch"]))
        if self._is_duplicate(rid):
            self.state["aborted"] += 1
            record = {"epoch": epoch, "ct_sha256": ct_sha}
            record.update(self._abort_record(epoch, ct_sha))
            self.state["requests"][rid] = record
            return
        record = {"epoch": epoch, "ct_sha256": ct_sha}
        dealing = self.state["published"].get(ct_sha)
        reject = not self._request_epoch_ok(epoch)
        if len(ct) != int(self.world["ct_len"]) or not isinstance(dealing, dict):
            reject = True
        valid = {}
        raw = 0
        if not reject:
            anchor_epoch = int(dealing.get("epoch", epoch))
            dealing = {"epoch": anchor_epoch, "ct_sha": ct_sha,
                       "ss_check": dealing.get("ss")}
            valid, raw = self._collect(epoch, rid, ct_sha,
                                       event.get("contributions") or [])
        if not reject and self._threshold_met(valid, raw):
            try:
                secret = self._reconstruct(valid)
                good = self._validate_result(secret, dealing)
            except Exception:
                secret, good = None, False
            if good:
                record.update({
                    "status": "ok",
                    "ss_sha256": hashlib.sha256(bytes(secret)).hexdigest(),
                    "parties": sorted(valid),
                })
                self.state["requests"][rid] = record
                self.state["accepted"] += 1
                return
        record.update(self._abort_record(epoch, ct_sha))
        self.state["requests"][rid] = record
        self.state["aborted"] += 1

    def _rotate(self, event: dict) -> None:
        self.state["epoch"] = int(event["epoch"])
        self.state["pk_b64"] = str(event.get("pk", self.state["pk_b64"]))
        published = event.get("published") or {}
        self.state["published"] = {str(k): {
            "epoch": int(v.get("epoch", event["epoch"])),
            "ss": str(v["ss"]),
            "shares": {str(p): str(q) for p, q in v["shares"].items()},
        } for k, v in published.items()}
        self.state["rotations"] = int(self.state["rotations"]) + 1

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "decaps":
            self._decaps(event)
        elif kind == "rotate":
            self._rotate(event)

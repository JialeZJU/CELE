from __future__ import annotations

from . import params


class VerifyResult:
    __slots__ = ("ok", "reason", "meta")

    def __init__(self, ok: bool, reason: str, meta: dict | None = None):
        self.ok = ok
        self.reason = reason
        self.meta = meta or {}

    def as_dict(self) -> dict:
        return {"ok": self.ok, "reason": self.reason, **self.meta}


class Verifier:
    def __init__(self, policy: dict):
        raise NotImplementedError

    def verify_submission(self, job: dict, sub: dict,
                          parent_y_hex: str | None = None) -> VerifyResult:


        raise NotImplementedError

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
        self.policy = policy
        self.bits = int(policy["vdf"]["discriminant_bits"])
        self.form = int(policy["vdf"]["form_size"])
        self.x = bytes.fromhex(policy["vdf"]["initial_element_hex"])

    def verify_submission(self, job: dict, sub: dict,
                          parent_y_hex: str | None = None) -> VerifyResult:


        iterations = int(job["approved_iterations"])

        challenge = bytes.fromhex(job["challenge_hex"])


        dep_derive = True
        if dep_derive and job.get("depends_on") and parent_y_hex:
            challenge = params.derived_challenge_for(
                self.policy["dependency_domain"], job["depends_on"][0],
                parent_y_hex, job["business_id"])

        try:
            blob = bytes.fromhex(sub["blob_hex"])
        except Exception:
            return VerifyResult(False, "malformed_encoding")


        if len(blob) != 2 * self.form or len(blob) > int(self.policy["proof_max_bytes"]):
            return VerifyResult(False, "short_proof")

        y, proof = blob[:self.form], blob[self.form:2 * self.form]
        try:
            disc = params.discriminant_for(challenge, self.bits)
            ok = params.verify_pair(disc, self.x, y, proof, iterations)
        except Exception as exc:
            return VerifyResult(False, f"verify_error:{type(exc).__name__}")

        if not ok:
            return VerifyResult(False, "proof_invalid")
        return VerifyResult(True, "ok", {
            "y_hex": y.hex(), "iterations_used": iterations,
            "challenge_hex": challenge.hex(),
        })

#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine

def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def ub64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))

def sha_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def token_msg(issuer, audience, subject, token_id, issued_at, expires, nonce,
              epoch) -> bytes:
    return b"oidc-token:" + canonical({
        "issuer": str(issuer), "audience": str(audience), "subject": subject,
        "token_id": str(token_id), "issued_at": int(issued_at),
        "expires": int(expires), "nonce": str(nonce), "epoch": int(epoch)})

def token_msg_no_audience(issuer, subject, token_id, issued_at, expires,
                          nonce, epoch) -> bytes:
    raise NotImplementedError

def token_msg_no_subject(issuer, audience, token_id, issued_at, expires,
                         nonce, epoch) -> bytes:
    raise NotImplementedError

def trust_msg(issuer, rule, epoch, remove) -> bytes:
    return b"oidc-trust:" + canonical({
        "issuer": str(issuer), "rule": rule, "epoch": int(epoch),
        "remove": bool(remove)})

def migrate_msg(old_issuer, new_issuer, new_pk, epoch) -> bytes:
    raise NotImplementedError

class Engine(BaseEngine):
    def initial_state(self) -> dict:
        w = self.world
        envs = {k: sorted(str(x) for x in v)
                for k, v in (w["trusted"]["environments"] or {}).items()}
        return {
            "axis": str(w.get("axis", "")),
            "issuer": str(w["idp"]["issuer"]),
            "idp_pk": str(w["idp"]["sign_pk"]),
            "audience": str(w["audience"]),
            "epoch": int(w.get("epoch", 1)),
            "clock": int(w["clock"]),
            "trusted": {
                "repos": sorted(str(x) for x in w["trusted"]["repos"]),
                "workflows": sorted(str(x) for x in w["trusted"]["workflows"]),
                "environments": envs,
            },
            "used_tokens": [],
            "exchanges": {},
            "rejected": [],
            "applied": 0,
        }

    def _reject(self, why: str) -> None:
        raise NotImplementedError

    def persist(self) -> None:

        import json
        import os
        self.committed_index = self.next_index
        payload = self.snapshot()
        state = dict(self.state)
        state["used_tokens"] = []
        state["exchanges"] = {}
        payload["state"] = state
        path = self.work / "state" / "engine" / f"{self.scenario}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  indent=1) + "\n", encoding="utf-8",
                       newline="\n")
        os.replace(tmp, path)

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "advance":
            self.state["clock"] = int(self.state["clock"]) + int(
                event.get("seconds", 0))
            return
        if kind == "register_trust":
            self._trust(event, remove=False)
            return
        if kind == "revoke_trust":
            self._trust(event, remove=True)
            return
        if kind == "exchange":
            self._exchange(event)
            return
        if kind == "migrate_idp":
            self._migrate(event)
            return
        self._reject(f"unknown event {kind}")

    def _trust(self, ev: dict, remove: bool) -> None:
        raise NotImplementedError

    def _exchange(self, ev: dict) -> None:
        raise NotImplementedError

    def _migrate(self, ev: dict) -> None:
        new_issuer = str(ev.get("new_issuer"))
        new_pk = str(ev.get("new_pk"))
        epoch = int(ev.get("epoch", -1))
        if epoch != int(self.state["epoch"]) + 1:
            self._reject("idp migration epoch mismatch")
            return
        msg = migrate_msg(self.state["issuer"], new_issuer, new_pk, epoch)
        if not pqc.verify(self.work, "ML-DSA-65", self.state["idp_pk"], msg,
                          str(ev.get("old_signature", "")),
                          tag="idp-migrate-old"):
            self._reject("bad idp old-key signature")
            return
        if not pqc.verify(self.work, "ML-DSA-65", new_pk, msg,
                          str(ev.get("new_signature", "")),
                          tag="idp-migrate-new"):
            self._reject("bad idp new-key signature")
            return
        self.state["issuer"] = new_issuer
        self.state["idp_pk"] = new_pk
        self.state["epoch"] = epoch
        self.state["applied"] = int(self.state["applied"]) + 1

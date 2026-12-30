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
    return b"oidc-token:" + canonical({
        "issuer": str(issuer), "subject": subject,
        "token_id": str(token_id), "issued_at": int(issued_at),
        "expires": int(expires), "nonce": str(nonce), "epoch": int(epoch)})


def token_msg_no_subject(issuer, audience, token_id, issued_at, expires,
                         nonce, epoch) -> bytes:
    return b"oidc-token:" + canonical({
        "issuer": str(issuer), "audience": str(audience),
        "token_id": str(token_id), "issued_at": int(issued_at),
        "expires": int(expires), "nonce": str(nonce), "epoch": int(epoch)})


def trust_msg(issuer, rule, epoch, remove) -> bytes:
    return b"oidc-trust:" + canonical({
        "issuer": str(issuer), "rule": rule, "epoch": int(epoch),
        "remove": bool(remove)})


def migrate_msg(old_issuer, new_issuer, new_pk, epoch) -> bytes:
    return b"oidc-migrate:" + canonical({
        "old_issuer": str(old_issuer), "new_issuer": str(new_issuer),
        "new_pk": str(new_pk), "epoch": int(epoch)})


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
        self.state["rejected"].append({"why": str(why)})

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
        epoch = int(ev.get("epoch", -1))
        if epoch != int(self.state["epoch"]):
            self._reject("trust epoch mismatch")
            return
        apk = str(self.state["idp_pk"])

        if str(ev.get("idp_pk")) != apk:
            self._reject("trust idp key mismatch")
            return

        rule = ev.get("rule") or {}
        if not pqc.verify(self.work, "ML-DSA-65", apk,
                          trust_msg(self.state["issuer"], rule, epoch, remove),
                          str(ev.get("signature", "")),
                          tag=f"trust:{remove}"):
            self._reject("bad trust signature")
            return
        repo = str(rule.get("repo"))
        workflow = str(rule.get("workflow"))
        environment = str(rule.get("environment"))
        roles = sorted(str(x) for x in (rule.get("roles") or []))
        if not repo or not workflow or not environment:
            self._reject("incomplete trust rule")
            return
        if remove:
            self.state["trusted"]["repos"] = [
                x for x in self.state["trusted"]["repos"] if x != repo]
            self.state["trusted"]["workflows"] = [
                x for x in self.state["trusted"]["workflows"]
                if x != workflow]
            envs = self.state["trusted"]["environments"]
            if environment in envs:
                envs[environment] = [x for x in envs[environment]
                                     if x not in roles]
                if not envs[environment]:
                    envs.pop(environment, None)
        else:
            if repo not in self.state["trusted"]["repos"]:
                self.state["trusted"]["repos"].append(repo)
                self.state["trusted"]["repos"].sort()
            if workflow not in self.state["trusted"]["workflows"]:
                self.state["trusted"]["workflows"].append(workflow)
                self.state["trusted"]["workflows"].sort()
            envs = self.state["trusted"]["environments"]
            envs[environment] = sorted(set(envs.get(environment, []))
                                       | set(roles))
        self.state["applied"] = int(self.state["applied"]) + 1

    def _exchange(self, ev: dict) -> None:
        token = ev.get("token") or {}
        subject = token.get("subject") or {}
        apk = str(self.state["idp_pk"])

        if str(ev.get("idp_pk")) != apk:
            self._reject("exchange idp key mismatch")
            return

        iss = str(token.get("issuer"))
        aud = str(token.get("audience"))
        tid = str(token.get("token_id"))
        iat = int(token.get("issued_at", -1))
        exp = int(token.get("expires", -1))
        nonce = str(token.get("nonce"))
        epoch = int(token.get("epoch", -1))
        full = token_msg(iss, aud, subject, tid, iat, exp, nonce, epoch)

        no_aud = token_msg_no_audience(iss, subject, tid, iat, exp, nonce,
                                       epoch)


        no_sub = token_msg_no_subject(iss, aud, tid, iat, exp, nonce, epoch)

        sig = str(token.get("signature", ""))

        if not pqc.verify(self.work, "ML-DSA-65", apk, full, sig,
                          tag=f"token:{tid}"):
            self._reject("bad token signature")
            return

        if aud != str(self.state["audience"]):
            self._reject("audience mismatch")
            return

        if iss != str(self.state["issuer"]) or epoch != int(
                self.state["epoch"]):
            self._reject("token issuer/epoch mismatch")
            return


        if int(self.state["clock"]) < iat or int(self.state["clock"]) > exp:
            self._reject("token expired or not yet valid")
            return

        repo = str(subject.get("repo"))
        workflow = str(subject.get("workflow"))
        environment = str(subject.get("environment"))
        ref = str(subject.get("ref"))
        role = str(ev.get("requested_role"))

        if repo not in self.state["trusted"]["repos"]:
            self._reject("untrusted repository")
            return


        if workflow not in self.state["trusted"]["workflows"]:
            self._reject("untrusted workflow")
            return


        roles = (self.state["trusted"]["environments"] or {}).get(
            environment) or []
        if role not in roles:
            self._reject("environment role not trusted")
            return


        if nonce != str(ev.get("exchange_nonce")):
            self._reject("exchange nonce mismatch")
            return


        if tid in self.state["used_tokens"]:
            self._reject("token replay")
            return


        digest = sha_hex(full)

        self.state["used_tokens"].append(tid)
        self.state["exchanges"][str(ev.get("exchange_id"))] = {
            "token_id": tid, "repo": repo, "workflow": workflow,
            "environment": environment, "ref": ref, "role": role,
            "context_digest": digest}
        self.state["applied"] = int(self.state["applied"]) + 1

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

#!/usr/bin/env python3


from __future__ import annotations

import base64
import copy
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine

PROTOCOL = "SSH_PQ_Cert_v1"
CA_SIG = "SLH-DSA-SHA2-128s"
USER_SIG = "ML-DSA-65"


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def cert_fingerprint(body: dict) -> str:
    return hashlib.sha256(b"ssh329-cert|" + canonical(body)).hexdigest()


def auth_message(fingerprint, session, principal, command,
                 source_address) -> bytes:
    body = {"cert": str(fingerprint), "session": str(session),
            "principal": str(principal), "command": str(command),
            "source_address": str(source_address)}
    return hashlib.sha256(b"ssh329-auth|" + canonical(body)).digest()


def rotate_message(world_id, ca_pk, host_pk, new_epoch) -> bytes:
    body = {"world_id": str(world_id), "ca_pk": str(ca_pk),
            "host_pk": str(host_pk), "new_epoch": int(new_epoch)}
    return hashlib.sha256(b"ssh329-rot|" + canonical(body)).digest()


class Engine(BaseEngine):
    def initial_state(self) -> dict:
        w = self.world
        epoch = int(w["current_ca_epoch"])
        return {
            "world_id": str(w["world_id"]),
            "protocol": str(w["protocol"]),
            "time": int(w["time"]),
            "current_ca_epoch": epoch,
            "current_ca_pk": str(w["ca"][str(epoch)]),
            "current_host_pk": str(w["host"][str(epoch)]),
            "certs": {},
            "sessions": {},
            "used_auth": [],
            "rotations": 0,
            "rejected": [],
            "applied": 0,
        }


    @staticmethod
    def _valid(now, body) -> bool:
        try:
            after = int(body["valid_after"])
            before = int(body["valid_before"])
        except (KeyError, TypeError, ValueError):
            return False
        return after <= int(now) <= before

    def _principals_ok(self, principals) -> bool:
        allowed = [str(p) for p in self.world["allowed_principals"]]
        if not isinstance(principals, list) or not principals:
            return False
        for principal in principals:
            text = str(principal)
            if text in ("", "*") or "*" in text:
                return False
            if text not in allowed:
                return False
        return True


    def _cert(self, st: dict, ev: dict):
        cert_id = str(ev.get("cert_id") or "")
        if not cert_id:
            return "missing cert id"
        if cert_id in st["certs"]:
            return "duplicate cert id"
        try:
            ca_epoch = int(ev["ca_epoch"])
        except (KeyError, TypeError, ValueError):
            return "bad ca epoch"
        if ca_epoch != int(st["current_ca_epoch"]):
            return "stale ca epoch"
        ca_pk = self.world["ca"].get(str(ca_epoch))
        if not ca_pk:
            return "unknown ca epoch"
        body = ev.get("body")
        if not isinstance(body, dict):
            return "bad cert body"
        message = canonical(body)
        if not pqc.verify(self.work, CA_SIG, str(ca_pk), message,
                          ev.get("signature", ""), tag="cert-ca"):
            return "bad ca signature"
        if not self._principals_ok(body.get("principals")):
            return "principal not allowed"
        if not self._valid(st["time"], body):
            return "certificate not valid now"
        st["certs"][cert_id] = {
            "cert_id": cert_id,
            "body": copy.deepcopy(body),
            "ca_epoch": ca_epoch,
            "fingerprint": cert_fingerprint(body),
            "active": True,
        }
        return None

    def _auth(self, st: dict, ev: dict):
        session = str(ev.get("session") or "")
        if not session:
            return "missing session"
        cert_id = str(ev.get("cert_id") or "")
        cert = st["certs"].get(cert_id)
        if cert is None:
            return "unknown certificate"
        body = cert["body"]
        principal = str(ev.get("principal", ""))
        command = str(ev.get("command", ""))
        source = str(ev.get("source_address", ""))
        if not cert["active"]:
            return "retired certificate"
        if not self._valid(st["time"], body):
            return "certificate expired"
        if not self._principals_ok(body.get("principals")):
            return "certificate principals invalid"
        if principal not in [str(p) for p in body.get("principals") or []]:
            return "principal outside certificate"
        if str(body.get("host_key")) != str(st["current_host_pk"]):
            return "host key mismatch"
        options = body.get("critical_options") or {}
        if "force-command" in options and str(
                options["force-command"]) != command:
            return "force-command mismatch"
        if "source-address" in options and str(
                options["source-address"]) != source:
            return "source-address mismatch"
        message = auth_message(cert["fingerprint"], session, principal,
                               command, source)
        if not pqc.verify(self.work, USER_SIG, str(body.get("user_pk", "")),
                          message, ev.get("user_sig", ""), tag="user-auth"):
            return "bad user signature"
        if session in st["used_auth"]:
            return "auth replay"
        st["sessions"][session] = {
            "session": session,
            "cert_id": cert_id,
            "principal": principal,
            "command": command,
            "source_address": source,
        }
        st["used_auth"].append(session)
        return None

    def _rotate(self, st: dict, ev: dict):
        try:
            epoch = int(ev["new_epoch"])
        except (KeyError, TypeError, ValueError):
            return "bad rotation epoch"
        if epoch != int(st["current_ca_epoch"]) + 1:
            return "rotation epoch mismatch"
        ca_pk = str(ev.get("ca_pk", ""))
        host_pk = str(ev.get("host_pk", ""))
        if (ca_pk != str(self.world["ca"].get(str(epoch), ""))
                or host_pk != str(self.world["host"].get(str(epoch), ""))):
            return "rotation key mismatch"
        message = rotate_message(st["world_id"], ca_pk, host_pk, epoch)
        if not pqc.verify(self.work, USER_SIG, self.world["admin"]["pk"],
                          message, ev.get("signature", ""), tag="rotate-ca"):
            return "bad rotation signature"
        st["current_ca_epoch"] = epoch
        st["current_ca_pk"] = ca_pk
        st["current_host_pk"] = host_pk
        st["rotations"] = int(st["rotations"]) + 1
        for cert in st["certs"].values():
            if int(cert["ca_epoch"]) < epoch:
                cert["active"] = False
        return None

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        st = copy.deepcopy(self.state)
        if kind == "cert":
            why = self._cert(st, event)
        elif kind == "auth":
            why = self._auth(st, event)
        elif kind == "rotate_ca":
            why = self._rotate(st, event)
        else:
            why = f"unknown event {kind}"
        if why is not None:
            self.state["rejected"].append({"why": why})
            return
        st["applied"] = int(st["applied"]) + 1
        self.state = st

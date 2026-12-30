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
        raise NotImplementedError

    def _auth(self, st: dict, ev: dict):
        raise NotImplementedError

    def _rotate(self, st: dict, ev: dict):
        raise NotImplementedError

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

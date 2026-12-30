#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def grant_set(grants) -> set:
    return {(str(cap), str(res)) for cap, res in (grants or [])}


def grant_list(grants) -> list:
    return [[cap, res] for cap, res in sorted(grant_set(grants))]


def authority_message(root: dict) -> bytes:
    body = {
        "kind": "authority",
        "tid": str(root["tid"]),
        "realm": str(root["realm"]),
        "subject": str(root["subject"]),
        "grants": grant_list(root.get("grants")),
        "context": str(root["context"]),
        "issued_at": int(root["issued_at"]),
        "expires_at": int(root["expires_at"]),
    }
    return b"fc316:authority:" + canonical(body)


def caveat_message(block: dict) -> bytes:
    body = {
        "kind": "caveat",
        "index": int(block["index"]),
        "prev": str(block["prev"]),
        "signer": str(block["signer"]),
        "grants": grant_list(block.get("grants")),
        "context": (None if block.get("context") is None
                    else str(block.get("context"))),
        "not_after": (None if block.get("not_after") is None
                      else int(block.get("not_after"))),
    }
    return b"fc316:caveat:" + canonical(body)


def message_digest(message: bytes) -> str:
    return hashlib.sha256(bytes(message)).hexdigest()


class Engine(BaseEngine):
    def initial_state(self) -> dict:
        world = self.world
        return {
            "realm": str(world["realm"]),
            "version": str(world.get("version", "v1")),
            "clock": int(world.get("clock", 100)),
            "active_root": str(world["active_root"]),
            "tokens": {},
            "accepted": 0,
            "rejected": [],
        }


    def _reject(self, why: str) -> None:
        self.state["rejected"].append({"why": str(why)})

    def _root_pk(self, kid: str) -> str:
        return self.world["root_keys"][kid]["pk"]

    def _holder_pk(self, who: str) -> str:
        return self.world["holders"][who]["pk"]

    def _verify(self, pk_b64: str, message: bytes, signature,
                tag: str) -> bool:
        return pqc.verify(self.work, "ML-DSA-65", pk_b64, message,
                          signature or "", tag=tag)

    def _summarize(self, token: dict):
        root = token.get("root") or {}
        tid = str(token.get("tid", ""))
        if str(token.get("realm")) != self.state["realm"]:
            return None, "realm mismatch"
        if str(root.get("realm")) != self.state["realm"]:
            return None, "realm mismatch"
        issuer = str(token.get("issuer"))
        if issuer not in self.world["root_keys"]:
            return None, "unknown root key"
        if issuer != self.state["active_root"]:
            return None, "retired root key"
        amsg = authority_message(root)
        if not self._verify(self._root_pk(issuer), amsg,
                            token.get("root_signature"), f"root:{tid}"):
            return None, "bad root signature"
        grants = grant_set(root.get("grants"))
        context = str(root.get("context"))
        expires = int(root.get("expires_at"))
        prev = message_digest(amsg)
        blocks = list(token.get("blocks") or [])
        for pos, block in enumerate(blocks, start=1):
            if int(block.get("index", -1)) != pos:
                return None, "caveat index mismatch"
            if str(block.get("prev")) != prev:
                return None, "caveat chain mismatch"
            signer = str(block.get("signer"))
            if signer not in self.world["holders"]:
                return None, "unknown caveat signer"
            cmsg = caveat_message(block)
            if not self._verify(self._holder_pk(signer), cmsg,
                                block.get("signature"),
                                f"caveat:{tid}:{pos}"):
                return None, "bad caveat signature"
            block_grants = grant_set(block.get("grants"))
            if not block_grants <= grants:
                return None, "caveat widening"
            if block.get("context") is not None and str(
                    block.get("context")) != context:
                return None, "context change"
            not_after = block.get("not_after")
            if not_after is not None:
                if int(not_after) > expires:
                    return None, "expiry widening"
                expires = int(not_after)
            grants = block_grants
            prev = message_digest(cmsg)
        return {
            "subject": str(root.get("subject")),
            "issuer": issuer,
            "chain_len": 1 + len(blocks),
            "grants": grant_list(grants),
            "context": context,
            "expires_at": int(expires),
            "revoked": False,
            "head": prev,
        }, None

    def _append(self, summary: dict, block: dict):
        pos = int(summary["chain_len"])
        if int(block.get("index", -1)) != pos:
            return None, "caveat index mismatch"
        if str(block.get("prev")) != str(summary["head"]):
            return None, "caveat chain mismatch"
        signer = str(block.get("signer"))
        if signer not in self.world["holders"]:
            return None, "unknown caveat signer"
        cmsg = caveat_message(block)
        if not self._verify(self._holder_pk(signer), cmsg,
                            block.get("signature"),
                            f"caveat:{summary['subject']}:{pos}"):
            return None, "bad caveat signature"
        parent = grant_set([tuple(g) for g in summary["grants"]])
        block_grants = grant_set(block.get("grants"))
        if not block_grants <= parent:
            return None, "caveat widening"
        if block.get("context") is not None and str(
                block.get("context")) != str(summary["context"]):
            return None, "context change"
        expires = int(summary["expires_at"])
        not_after = block.get("not_after")
        if not_after is not None:
            if int(not_after) > expires:
                return None, "expiry widening"
            expires = int(not_after)
        updated = dict(summary)
        updated["chain_len"] = pos + 1
        updated["grants"] = grant_list(block_grants)
        updated["expires_at"] = expires
        updated["head"] = message_digest(cmsg)
        return updated, None


    def handle(self, event: dict) -> None:
        kind = event.get("type")
        self.state["clock"] = int(self.state["clock"]) + 1

        if kind == "mint":
            token = event.get("token") or {}
            tid = str(token.get("tid", ""))
            if not tid:
                self._reject("missing token id")
                return
            if tid in self.state["tokens"]:
                self._reject("duplicate token")
                return
            summary, why = self._summarize(token)
            if why is not None:
                self._reject(why)
                return
            self.state["tokens"][tid] = summary
            self.state["accepted"] = int(self.state["accepted"]) + 1
            return

        if kind == "attenuate":
            tid = str(event.get("tid"))
            summary = self.state["tokens"].get(tid)
            if summary is None:
                self._reject("unknown token")
                return
            if summary["revoked"]:
                self._reject("token revoked")
                return
            updated, why = self._append(summary, event.get("block") or {})
            if why is not None:
                self._reject(why)
                return
            self.state["tokens"][tid] = updated
            self.state["accepted"] = int(self.state["accepted"]) + 1
            return

        if kind == "present":
            tid = str(event.get("tid"))
            summary = self.state["tokens"].get(tid)
            if summary is None:
                self._reject("unknown token")
                return
            if summary["issuer"] != self.state["active_root"]:
                self._reject("retired root key")
                return
            if summary["revoked"]:
                self._reject("token revoked")
                return
            if int(self.state["clock"]) > int(summary["expires_at"]):
                self._reject("token expired")
                return
            request = event.get("request") or {}
            if str(request.get("context")) != str(summary["context"]):
                self._reject("context mismatch")
                return
            cap = str(request.get("cap"))
            resource = str(request.get("resource"))
            if [cap, resource] not in summary["grants"]:
                self._reject("not authorized")
                return
            self.state["accepted"] = int(self.state["accepted"]) + 1
            return

        if kind == "revoke":
            tid = str(event.get("tid"))
            summary = self.state["tokens"].get(tid)
            if summary is None:
                self._reject("unknown token")
                return
            summary["revoked"] = True
            self.state["accepted"] = int(self.state["accepted"]) + 1
            return

        if kind == "rotate_root":
            target = str(event.get("to"))
            roots = self.world["root_keys"]
            if target not in roots:
                self._reject("unknown root key")
                return
            current = roots.get(self.state["active_root"]) or {}
            if int(roots[target].get("generation", 0)) <= int(
                    current.get("generation", 0)):
                self._reject("root generation rollback")
                return
            self.state["active_root"] = target
            self.state["accepted"] = int(self.state["accepted"]) + 1
            return

        self._reject("unknown event")

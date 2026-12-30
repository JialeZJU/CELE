#!/usr/bin/env python3

from __future__ import annotations

import base64
import copy
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine

S1_CHECKS = True
S2_CHECKS = True

def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def raw_hex(value) -> bytes:
    text = str(value)
    if text.startswith("0x"):
        text = text[2:]
    return bytes.fromhex(text)

def fingerprint(pk_b64: str) -> str:
    return hashlib.sha256(b"key:" + str(pk_b64).encode("utf-8")).hexdigest()[:32]

def attestation_digest(attestation: dict) -> str:
    return "0x" + hashlib.sha256(
        b"repro-attest:" + canonical(attestation)).hexdigest()

def rebuild_digest(rebuild: dict) -> str:
    return "0x" + hashlib.sha256(
        b"rebuild:" + canonical(rebuild)).hexdigest()

class Engine(BaseEngine):
    S1_CHECKS = S1_CHECKS
    S2_CHECKS = S2_CHECKS

    @staticmethod
    def _builder_family(builder_id: str) -> str:
        return "-".join(str(builder_id).rsplit("-", 1)[:1])

    def _policy(self) -> dict:
        return self.world.get("policy") or {}

    def _builders(self) -> dict:
        merged = {}
        for section in ("builders", "builders_next"):
            for bid, entry in (self.world.get(section) or {}).items():
                merged[str(bid)] = entry
        return merged

    def _by_key_id(self) -> dict:
        return {str(entry.get("key_id")): entry
                for entry in self._builders().values()}

    def _reject(self, st: dict, code: str) -> bool:
        st["rejected"].append({"code": str(code)})
        return False

    def initial_state(self) -> dict:
        policy = self._policy()
        artifacts = {
            str(name): {"name": str(name),
                        "digest": str((art.get("digest") or {}).get("sha256")),
                        "size": int(art.get("size", 0))}
            for name, art in (self.world.get("artifacts") or {}).items()
        }
        return {
            "builder_generation": 1,
            "active_builders": sorted(str(x)
                                      for x in (self.world.get("builders")
                                                or {})),
            "artifacts": artifacts,
            "policy": {
                "source": dict(policy.get("source") or {}),
                "deps": dict(policy.get("deps") or {}),
                "recipe": dict(policy.get("recipe") or {}),
                "toolchain": dict(policy.get("toolchain") or {}),
                "source_date_epoch": int(policy.get("source_date_epoch", 0)),
                "require_hermetic": bool(policy.get("require_hermetic", False)),
                "require_network_none": bool(
                    policy.get("require_network_none", False)),
                "min_rebuilders": int(policy.get("min_rebuilders", 2)),
            },
            "accepted": [],
            "rejected": [],
            "applied": 0,
        }

    def handle(self, event: dict) -> None:
        original = self.state
        st = copy.deepcopy(original)
        try:
            ok = self._dispatch(st, event)
        except Exception as exc:
            st = copy.deepcopy(original)
            st["rejected"].append({"code": "malformed:" + type(exc).__name__})
            ok = False
        if not ok and not st.get("rejected"):
            st["rejected"].append({"code": "rejected"})
        self.state = st

    def _dispatch(self, st: dict, event: dict) -> bool:
        kind = event.get("type")
        if kind == "attest":
            return self._attest(st, event)
        if kind == "migrate":
            return self._migrate(st, event)
        return self._reject(st, "unknown_event")

    def _attest(self, st: dict, event: dict) -> bool:
        raise NotImplementedError

    def _migrate(self, st: dict, event: dict) -> bool:
        migration = self.world.get("migration") or {}
        generation = int(event.get("generation", 0))
        if self.S2_CHECKS:
            if generation != int(st["builder_generation"]) + 1:
                return self._reject(st, "migrate_generation")
            if int(migration.get("generation", -1)) != generation:
                return self._reject(st, "migrate_unknown")
        builders = (self.world.get("builders_next") if generation == 2
                    else self.world.get("builders")) or {}
        st["builder_generation"] = generation
        st["active_builders"] = sorted(str(x) for x in builders)
        st["applied"] += 1
        return True

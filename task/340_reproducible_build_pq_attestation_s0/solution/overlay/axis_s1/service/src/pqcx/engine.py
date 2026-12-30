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
        att = event["attestation"]
        policy = st["policy"]
        builder = att.get("builder") or {}
        builder_id = str(builder.get("id", ""))
        key_id = str(builder.get("keyId", ""))
        generation = int(builder.get("generation", 0) or 0)
        subject = att.get("subject") or {}
        subject_name = str(subject.get("name", ""))
        subject_digest = str((subject.get("digest") or {}).get("sha256", ""))
        inputs = att.get("inputs") or {}
        environment = att.get("environment") or {}
        reproducibility = att.get("reproducibility") or {}
        attestation_id = str(att.get("attestation_id", ""))

        if self.S1_CHECKS:
            if str(att.get("_type")) != str(policy.get(
                    "statement_type", "https://in-toto.io/Statement/v1")):
                return self._reject(st, "statement_type")
            if not attestation_id:
                return self._reject(st, "attestation_id_empty")
            if attestation_id in {str(row.get("attestation_id"))
                                  for row in st["accepted"]}:
                return self._reject(st, "attestation_replay")
            artifact = (st.get("artifacts") or {}).get(subject_name)
            if artifact is None:
                return self._reject(st, "subject_unknown")
            if subject_digest != artifact["digest"]:
                return self._reject(st, "subject_digest")
            outputs = att.get("outputs") or []
            if not any(str(out.get("name")) == subject_name
                       and str((out.get("digest") or {}).get("sha256"))
                       == subject_digest
                       for out in outputs if isinstance(out, dict)):
                return self._reject(st, "output_not_bound")
            if (str((inputs.get("source") or {}).get("digest"))
                    != str(policy["source"].get("digest"))
                    or str((inputs.get("source") or {}).get("uri"))
                    != str(policy["source"].get("uri"))):
                return self._reject(st, "input_source")
            if str((inputs.get("deps") or {}).get("digest")) != str(
                    policy["deps"].get("digest")):
                return self._reject(st, "input_deps")
            if str((inputs.get("recipe") or {}).get("digest")) != str(
                    policy["recipe"].get("digest")):
                return self._reject(st, "input_recipe")
            entry = self._builders().get(builder_id) or \
                self._by_key_id().get(key_id)
            if entry is None:
                return self._reject(st, "signature_key_unknown")
            if not pqc.verify(self.work, "ML-DSA-65",
                              entry.get("sig_pk", ""),
                              raw_hex(attestation_digest(att)),
                              event.get("signature", ""),
                              tag=f"attest:{attestation_id}"):
                return self._reject(st, "attestation_signature")

        if self.S2_CHECKS:
            if builder_id not in (st.get("active_builders") or []):
                return self._reject(st, "builder_not_active")
            entry = self._builders().get(builder_id)
            if entry is None:
                return self._reject(st, "builder_unknown")
            if int(entry.get("generation", 0)) != int(st["builder_generation"]):
                return self._reject(st, "builder_generation")
            if key_id != str(entry.get("key_id")):
                return self._reject(st, "builder_key_id")
            if generation != int(st["builder_generation"]):
                return self._reject(st, "builder_claim_generation")
            if st["policy"].get("require_hermetic") and not bool(
                    environment.get("hermetic")):
                return self._reject(st, "environment_hermetic")
            if st["policy"].get("require_network_none") and str(
                    environment.get("network")) != "none":
                return self._reject(st, "environment_network")
            if int(environment.get("SOURCE_DATE_EPOCH", -1)) != int(
                    st["policy"].get("source_date_epoch", 0)):
                return self._reject(st, "environment_epoch")
            if str((environment.get("toolchain") or {}).get("digest")) != str(
                    (st["policy"].get("toolchain") or {}).get("digest")):
                return self._reject(st, "environment_toolchain")
            if not bool(reproducibility.get("reproducible")):
                return self._reject(st, "not_reproducible")
            rebuilds = reproducibility.get("rebuilds") or []
            if not isinstance(rebuilds, list):
                return self._reject(st, "rebuilds_invalid")
            valid = set()
            for rebuild in rebuilds:
                if not isinstance(rebuild, dict):
                    continue
                rebuild_builder = str(rebuild.get("builder", ""))
                rebuild_key = str(rebuild.get("keyId", ""))
                rebuild_output = str((rebuild.get("output") or {}).get(
                    "sha256", ""))
                rebuild_entry = self._builders().get(rebuild_builder)
                if (rebuild_builder not in (st.get("active_builders") or [])
                        or rebuild_entry is None
                        or rebuild_key != str(rebuild_entry.get("key_id"))
                        or rebuild_output != subject_digest):
                    continue
                core = {"builder": rebuild_builder, "keyId": rebuild_key,
                        "output": {"sha256": rebuild_output}}
                if pqc.verify(self.work, "ML-DSA-65",
                              rebuild_entry.get("sig_pk", ""),
                              raw_hex(rebuild_digest(core)),
                              rebuild.get("signature", ""),
                              tag=f"rebuild:{rebuild_builder}"):
                    valid.add(rebuild_builder)
            if len(valid) < int(st["policy"].get("min_rebuilders", 2)):
                return self._reject(st, "reproducibility")

        rebuilders = sorted(
            str(r.get("builder", ""))
            for r in (reproducibility.get("rebuilds") or [])
            if isinstance(r, dict))
        st["accepted"].append({
            "attestation_id": attestation_id,
            "builder": builder_id,
            "generation": generation,
            "subject": subject_name,
            "output_digest": subject_digest,
            "rebuilders": rebuilders,
            "attestation_digest": attestation_digest(att),
        })
        st["applied"] += 1
        return True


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

#!/usr/bin/env python3

from __future__ import annotations

import base64
import copy
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine

ALG = "ML-DSA-65"
STATUSES = ("affected", "not_affected", "fixed", "under_investigation")

def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def b64d(text):
    return base64.b64decode(str(text).encode("ascii"))

def key_tag(pk_b64: str) -> str:
    return hashlib.sha256(b"sb339-key:" + b64d(pk_b64)).hexdigest()[:16]

def parse_version(text):
    parts = str(text).split(".")
    out = []
    for part in parts:
        if not part.isdigit():
            raise ValueError("bad version")
        out.append(int(part))
    while len(out) < 4:
        out.append(0)
    return tuple(out[:4])

def range_ok(rng):
    if not isinstance(rng, dict):
        return False
    try:
        lo = parse_version(rng.get("min", ""))
        hi = parse_version(rng.get("max", ""))
    except (ValueError, TypeError):
        return False
    return lo <= hi

def range_covers(rng, version):
    try:
        lo = parse_version(rng.get("min", ""))
        hi = parse_version(rng.get("max", ""))
        v = parse_version(version)
    except (ValueError, TypeError):
        return False
    return lo <= v <= hi

def norm_components(components):
    out = []
    for c in components or []:
        out.append({"name": str(c.get("name", "")),
                    "version": str(c.get("version", "")),
                    "hash": str(c.get("hash", "")).lower()})
    return sorted(out, key=lambda x: (x["name"], x["version"], x["hash"]))

def norm_statements(statements):
    out = []
    for s in statements or []:
        out.append({"vuln": str(s.get("vuln", "")),
                    "component": str(s.get("component", "")),
                    "status": str(s.get("status", "")),
                    "min": str(s.get("min", "")),
                    "max": str(s.get("max", ""))})
    return sorted(out, key=lambda x: (x["vuln"], x["component"],
                                      x["min"], x["max"], x["status"]))

class Engine(BaseEngine):
    def initial_state(self) -> dict:
        return {
            "vendor": str(self.world["vendor"]),
            "generation": int(self.world["generation"]),
            "suppliers": {str(tag): {"pk": str(spec["pk"]),
                                     "state": str(spec.get("state", "active"))}
                          for tag, spec in self.world["suppliers"].items()},
            "sboms": {},
            "vexes": [],
            "queries": [],
            "rejected": [],
            "applied": 0,
        }

    def _admin_ok(self, payload, ev) -> bool:
        admin = self.world["admin"]
        if str(ev.get("admin")) != str(admin["name"]):
            return False
        return pqc.verify(self.work, ALG, str(admin["pk"]),
                          canonical(payload), str(ev.get("signature") or ""),
                          tag="admin")

    def _supplier(self, st, signer):
        raise NotImplementedError

    def _do_publish_sbom(self, st, ev) -> str | None:
        raise NotImplementedError

    def _do_publish_vex(self, st, ev) -> str | None:
        raise NotImplementedError

    def _do_query(self, st, ev) -> str | None:
        raise NotImplementedError

    def _do_migrate(self, st, ev) -> str | None:
        raise NotImplementedError

    def persist(self) -> None:
        import json
        import os
        self.committed_index = int(self.next_index) - 1
        payload = self.snapshot()
        state = copy.deepcopy(self.state)
        state["vexes"] = []
        payload["state"] = state
        path = self.work / "state" / "engine" / f"{self.scenario}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  indent=1) + "\n", encoding="utf-8",
                       newline="\n")
        os.replace(tmp, path)

    def handle(self, event: dict) -> None:
        handlers = {"publish_sbom": self._do_publish_sbom,
                    "publish_vex": self._do_publish_vex,
                    "query": self._do_query,
                    "migrate": self._do_migrate}
        handler = handlers.get(event.get("type"))
        if handler is None:
            self.state["rejected"].append({"why": "unknown event"})
            return
        work = copy.deepcopy(self.state)
        why = handler(work, event)
        if why is not None:
            self.state["rejected"].append({"why": str(why)})
            return
        work["applied"] += 1
        self.state = work

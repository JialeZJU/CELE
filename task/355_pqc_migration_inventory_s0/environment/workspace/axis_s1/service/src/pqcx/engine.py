#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine
from .mlkem355 import encaps_deterministic as _kem_encaps

U_BYTES = 960

def _canon(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def _sha(value) -> str:
    return hashlib.sha256(_canon(value)).hexdigest()

def _sha_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def _lp(raw: bytes) -> bytes:
    return len(raw).to_bytes(4, "big") + raw

def _ct_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    d = 0
    for x, y in zip(a, b):
        d |= x ^ y
    return d == 0

def _node(d: dict) -> dict:
    return {"id": str(d.get("id", "")),
            "algorithm": str(d.get("algorithm", "")),
            "version": str(d.get("version", "")),
            "deps": sorted(str(x) for x in (d.get("deps") or []))}

class Engine(BaseEngine):
    def initial_state(self) -> dict:
        return {"axis": self.world.get("axis"),
                "backend_version": self.world["version"],
                "accepted": 0, "rejected": 0,
                "records": [], "reasons": {},
                "last_inventory": {}, "migrated": []}

    def _base_record(self, kind, rid):
        return {"kind": kind, "id": str(rid), "accepted": False,
                "reason": "", "revision": "", "nodes": 0,
                "missing_ok": False, "duplicate_ok": False,
                "algorithm_ok": False, "cycle_ok": False,
                "attest_ok": False, "order_ok": False,
                "rollback_ok": False, "node": "", "endpoint_version": "",
                "version_ok": False, "ct_ok": False, "ct_sha256": ""}

    def _finish(self, rec, reason):
        rec["reason"] = reason
        rec["accepted"] = reason == "ok"
        self.state["records"].append(rec)
        self.state["reasons"][reason] = self.state["reasons"].get(reason, 0) + 1
        if rec["accepted"]:
            self.state["accepted"] += 1
        else:
            self.state["rejected"] += 1

    def _expected_version(self) -> str:
        return self.state["backend_version"]

    def _missing_ok(self, nodes):
        return True

    def _duplicate_ok(self, nodes):
        return True

    def _algorithm_ok(self, nodes):
        return True

    def _cycle_ok(self, nodes):
        raise NotImplementedError

    def _cycle_ok_unused(self, nodes):
        adj = {n["id"]: [d for d in n["deps"] if d in {x["id"] for x in nodes}]
               for n in nodes}
        state = {}

        def visit(u):
            if state.get(u) == 1:
                return False
            if state.get(u) == 2:
                return True
            state[u] = 1
            for v in adj.get(u, []):
                if not visit(v):
                    return False
            state[u] = 2
            return True

        return all(visit(u) for u in adj)

    def _bound(self, revision, node):
        raise NotImplementedError

    def _attest_ok(self, ev, nodes):
        raise NotImplementedError

    def _attest_ok_unused(self, ev, nodes):
        revision = str(ev.get("revision", ""))
        signer = self.world["signers"].get(revision)
        if signer is None:
            return False
        for raw, node in zip(ev.get("attestations") or [], nodes):
            if not pqc.verify(self.work, "ML-DSA-65", signer["pk"],
                              self._bound(revision, node), str(raw),
                              tag=f"inventory:{revision}"):
                return False
        return len(ev.get("attestations") or []) == len(nodes)

    def _order_ok(self, ev, nodes):
        raise NotImplementedError

    def _rollback_ok(self, ev):
        raise NotImplementedError

    def _endpoint_version_ok(self, version):
        return version == self._expected_version()

    def _endpoint_ct_ok(self, ct, m):
        raise NotImplementedError

    def _inventory(self, ev):
        raise NotImplementedError

    def _plan(self, ev):
        raise NotImplementedError

    def _endpoint(self, ev):
        raise NotImplementedError

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "inventory":
            self._inventory(event)
            return
        if kind == "plan":
            self._plan(event)
            return
        if kind == "endpoint":
            self._endpoint(event)
            return
        if kind == "migrate":
            self.state["backend_version"] = str(event.get("version"))
            self.state["records"].append(
                {"kind": "migrate", "revision": self.state["backend_version"]})
            return
        rec = self._base_record("event", event.get("request_id", ""))
        rec["type"] = str(kind)
        self._finish(rec, "unknown_event")

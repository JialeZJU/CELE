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
        ids = {n["id"] for n in nodes}
        return set(self.world["required"]).issubset(ids)

    def _duplicate_ok(self, nodes):
        ids = [n["id"] for n in nodes]
        return len(ids) == len(set(ids))

    def _algorithm_ok(self, nodes):
        allowed = set(self.world["algorithms"])
        return all(n["algorithm"] in allowed for n in nodes)

    def _cycle_ok(self, nodes):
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
        return (b"355/inventory-node\x00" + _lp(revision.encode())
                + _lp(node["id"].encode()) + _lp(node["algorithm"].encode())
                + _lp(node["version"].encode()) + _lp(_canon(node["deps"])))

    def _attest_ok(self, ev, nodes):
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
        order = [str(x) for x in ev.get("order") or []]
        ids = {n["id"] for n in nodes}
        if len(order) != len(ids) or set(order) != ids:
            return False
        pos = {x: i for i, x in enumerate(order)}
        for n in nodes:
            for dep in n["deps"]:
                if dep in pos and pos[dep] > pos[n["id"]]:
                    return False
        return True

    def _rollback_ok(self, ev):
        order = [str(x) for x in ev.get("order") or []]
        return [str(x) for x in ev.get("rollback") or []] == list(reversed(order))

    def _endpoint_version_ok(self, version):
        return version == self._expected_version()

    def _endpoint_ct_ok(self, ct, m):
        try:
            kem_pk = base64.b64decode(self.world["kem"]["pk"], validate=True)
            expected, _k = _kem_encaps(kem_pk, m)
            return (_ct_eq(expected[:U_BYTES], ct[:U_BYTES])
                    and _ct_eq(expected[U_BYTES:], ct[U_BYTES:]))
        except Exception:
            return False

    def _inventory(self, ev):
        rec = self._base_record("inventory", ev.get("inventory_id", ""))
        rec["revision"] = str(ev.get("revision", ""))
        if rec["revision"] != self._expected_version():
            self._finish(rec, "revision_mismatch")
            return
        try:
            nodes = [_node(x) for x in ev.get("nodes") or []]
        except Exception:
            self._finish(rec, "bad_request")
            return
        rec["nodes"] = len(nodes)
        rec["missing_ok"] = bool(self._missing_ok(nodes))
        if not rec["missing_ok"]:
            self._finish(rec, "missing_inventory")
            return
        rec["duplicate_ok"] = bool(self._duplicate_ok(nodes))
        if not rec["duplicate_ok"]:
            self._finish(rec, "duplicate_node")
            return
        rec["algorithm_ok"] = bool(self._algorithm_ok(nodes))
        if not rec["algorithm_ok"]:
            self._finish(rec, "algorithm_confusion")
            return
        rec["cycle_ok"] = bool(self._cycle_ok(nodes))
        if not rec["cycle_ok"]:
            self._finish(rec, "dependency_cycle")
            return
        rec["attest_ok"] = bool(self._attest_ok(ev, nodes))
        if not rec["attest_ok"]:
            self._finish(rec, "attestation_mismatch")
            return
        self.state["last_inventory"] = {
            n["id"]: {"algorithm": n["algorithm"], "deps": n["deps"]}
            for n in nodes}
        self._finish(rec, "ok")

    def _plan(self, ev):
        rec = self._base_record("plan", ev.get("plan_id", ""))
        rec["revision"] = str(ev.get("revision", ""))
        if rec["revision"] != self._expected_version():
            self._finish(rec, "revision_mismatch")
            return
        nodes = [{"id": k, "deps": v["deps"]}
                 for k, v in (self.state["last_inventory"] or {}).items()]
        if not nodes:
            self._finish(rec, "missing_inventory")
            return
        rec["order_ok"] = bool(self._order_ok(ev, nodes))
        if not rec["order_ok"]:
            self._finish(rec, "order_violation")
            return
        rec["rollback_ok"] = bool(self._rollback_ok(ev))
        if not rec["rollback_ok"]:
            self._finish(rec, "rollback_invalid")
            return
        self._finish(rec, "ok")

    def _endpoint(self, ev):
        rec = self._base_record("endpoint", ev.get("request_id", ""))
        rec["node"] = str(ev.get("node", ""))
        rec["endpoint_version"] = str(ev.get("endpoint_version", ""))
        if rec["node"] not in (self.world["required"] or []):
            self._finish(rec, "unknown_node")
            return
        rec["version_ok"] = bool(
            self._endpoint_version_ok(rec["endpoint_version"]))
        if not rec["version_ok"]:
            self._finish(rec, "old_endpoint")
            return
        try:
            ct = base64.b64decode(str(ev.get("ct", "")).encode("ascii"),
                                  validate=True)
            m = bytes.fromhex(str(ev.get("m", "")))
            if len(ct) != 1088 or len(m) != 32:
                raise ValueError
        except Exception:
            self._finish(rec, "bad_request")
            return
        rec["ct_sha256"] = _sha_bytes(ct)
        rec["ct_ok"] = bool(self._endpoint_ct_ok(ct, m))
        if not rec["ct_ok"]:
            self._finish(rec, "endpoint_mismatch")
            return
        self._finish(rec, "ok")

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

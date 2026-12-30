#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mlkem_oracle as kem

U_BYTES = 960


def canon(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode()


def sha_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def lp(raw):
    return len(raw).to_bytes(4, "big") + raw


def ct_eq(a, b):
    if len(a) != len(b):
        return False
    d = 0
    for x, y in zip(a, b):
        d |= x ^ y
    return d == 0


def node_of(d):
    return {"id": str(d.get("id", "")),
            "algorithm": str(d.get("algorithm", "")),
            "version": str(d.get("version", "")),
            "deps": sorted(str(x) for x in (d.get("deps") or []))}


def bound(revision, node):
    return (b"355/inventory-node\x00" + lp(revision.encode())
            + lp(node["id"].encode()) + lp(node["algorithm"].encode())
            + lp(node["version"].encode()) + lp(canon(node["deps"])))


def verify(pk_b64, revision, node, sig_text):
    try:
        ml_dsa_65.verify(base64.b64decode(pk_b64, validate=True),
                         bound(revision, node),
                         base64.b64decode(str(sig_text).encode(), validate=True))
        return True
    except Exception:
        return False


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_events(path):
    out = []
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def initial_state(world):
    return {"axis": world.get("axis"), "backend_version": world["version"],
            "accepted": 0, "rejected": 0, "records": [], "reasons": {},
            "last_inventory": {}, "migrated": []}


def base_record(kind, rid):
    return {"kind": kind, "id": str(rid), "accepted": False, "reason": "",
            "revision": "", "nodes": 0, "missing_ok": False,
            "duplicate_ok": False, "algorithm_ok": False, "cycle_ok": False,
            "attest_ok": False, "order_ok": False, "rollback_ok": False,
            "node": "", "endpoint_version": "", "version_ok": False,
            "ct_ok": False, "ct_sha256": ""}


def finish(st, rec, reason):
    rec["reason"] = reason
    rec["accepted"] = reason == "ok"
    st["records"].append(rec)
    st["reasons"][reason] = st["reasons"].get(reason, 0) + 1
    if rec["accepted"]:
        st["accepted"] += 1
    else:
        st["rejected"] += 1


def cycle_ok(nodes):
    ids = {n["id"] for n in nodes}
    adj = {n["id"]: [d for d in n["deps"] if d in ids] for n in nodes}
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


def process(st, world, ev, sealed, detail):
    kind = ev.get("type")
    if kind == "migrate":
        st["backend_version"] = str(ev.get("version"))
        st["records"].append({"kind": "migrate",
                              "revision": st["backend_version"]})
        return
    if kind == "inventory":
        rec = base_record("inventory", ev.get("inventory_id", ""))
        rec["revision"] = str(ev.get("revision", ""))
        if rec["revision"] != st["backend_version"]:
            finish(st, rec, "revision_mismatch")
            return
        nodes = [node_of(x) for x in ev.get("nodes") or []]
        rec["nodes"] = len(nodes)
        ids = {n["id"] for n in nodes}
        rec["missing_ok"] = set(world["required"]).issubset(ids)
        if not rec["missing_ok"]:
            finish(st, rec, "missing_inventory")
            return
        rec["duplicate_ok"] = len(ids) == len(nodes)
        if not rec["duplicate_ok"]:
            finish(st, rec, "duplicate_node")
            return
        rec["algorithm_ok"] = all(n["algorithm"] in world["algorithms"]
                                  for n in nodes)
        if not rec["algorithm_ok"]:
            finish(st, rec, "algorithm_confusion")
            return
        rec["cycle_ok"] = cycle_ok(nodes)
        if not rec["cycle_ok"]:
            finish(st, rec, "dependency_cycle")
            return
        signer = world["signers"].get(rec["revision"])
        atts = ev.get("attestations") or []
        ok = bool(signer) and len(atts) == len(nodes) and all(
            verify(signer["pk"], rec["revision"], n, s)
            for n, s in zip(nodes, atts))
        rec["attest_ok"] = bool(ok)
        if not ok:
            finish(st, rec, "attestation_mismatch")
            return
        st["last_inventory"] = {
            n["id"]: {"algorithm": n["algorithm"], "deps": n["deps"]}
            for n in nodes}
        finish(st, rec, "ok")
        return
    if kind == "plan":
        rec = base_record("plan", ev.get("plan_id", ""))
        rec["revision"] = str(ev.get("revision", ""))
        if rec["revision"] != st["backend_version"]:
            finish(st, rec, "revision_mismatch")
            return
        nodes = [{"id": k, "deps": v["deps"]}
                 for k, v in (st["last_inventory"] or {}).items()]
        if not nodes:
            finish(st, rec, "missing_inventory")
            return
        order = [str(x) for x in ev.get("order") or []]
        ids = {n["id"] for n in nodes}
        ok = len(order) == len(ids) and set(order) == ids
        if ok:
            pos = {x: i for i, x in enumerate(order)}
            for n in nodes:
                for dep in n["deps"]:
                    if dep in pos and pos[dep] > pos[n["id"]]:
                        ok = False
        rec["order_ok"] = bool(ok)
        if not ok:
            finish(st, rec, "order_violation")
            return
        rb = [str(x) for x in ev.get("rollback") or []]
        rec["rollback_ok"] = rb == list(reversed(order))
        if not rec["rollback_ok"]:
            finish(st, rec, "rollback_invalid")
            return
        finish(st, rec, "ok")
        return
    if kind == "endpoint":
        rec = base_record("endpoint", ev.get("request_id", ""))
        rec["node"] = str(ev.get("node", ""))
        rec["endpoint_version"] = str(ev.get("endpoint_version", ""))
        if rec["node"] not in world["required"]:
            finish(st, rec, "unknown_node")
            return
        rec["version_ok"] = rec["endpoint_version"] == st["backend_version"]
        if not rec["version_ok"]:
            finish(st, rec, "old_endpoint")
            return
        try:
            ct = base64.b64decode(str(ev.get("ct", "")).encode(), validate=True)
            m = bytes.fromhex(str(ev.get("m", "")))
            if len(ct) != 1088 or len(m) != 32:
                raise ValueError
        except Exception:
            finish(st, rec, "bad_request")
            return
        pk = base64.b64decode(world["kem"]["pk"], validate=True)
        expected, k_expected = kem.encaps_deterministic(pk, m)
        rec["ct_sha256"] = sha_bytes(ct)
        rec["ct_ok"] = (ct_eq(expected[:U_BYTES], ct[:U_BYTES])
                        and ct_eq(expected[U_BYTES:], ct[U_BYTES:]))
        real = None
        try:
            sk = base64.b64decode(sealed["kem_sk"], validate=True)
            real = bool(ml_kem_768.decaps(sk, ct) == k_expected)
        except Exception as exc:
            detail.setdefault("decaps_errors", []).append(str(exc))
        detail.setdefault("endpoints", []).append(
            {"id": rec["id"], "real_decaps": real, "u_v": bool(rec["ct_ok"])})
        if not rec["ct_ok"]:
            finish(st, rec, "endpoint_mismatch")
            return
        finish(st, rec, "ok")
        return
    rec = base_record("event", ev.get("request_id", ""))
    rec["type"] = str(kind)
    finish(st, rec, "unknown_event")


def simulate(world, events, sealed, detail=None):
    detail = {} if detail is None else detail
    st = initial_state(world)
    for ev in events:
        if ev.get("type") == "crash":
            continue
        process(st, world, ev, sealed, detail)
    return st


def norm_state(state):
    if not isinstance(state, dict):
        return None
    recs = []
    for r in state.get("records") or []:
        recs.append({k: r.get(k) for k in (
            "kind", "id", "accepted", "reason", "revision", "nodes",
            "missing_ok", "duplicate_ok", "algorithm_ok", "cycle_ok",
            "attest_ok", "order_ok", "rollback_ok", "node",
            "endpoint_version", "version_ok", "ct_ok", "ct_sha256", "type")})
    return {"axis": state.get("axis"),
            "backend_version": state.get("backend_version"),
            "accepted": int(state.get("accepted", 0)),
            "rejected": int(state.get("rejected", 0)),
            "records": recs,
            "reasons": {str(k): int(v) for k, v in
                        (state.get("reasons") or {}).items()},
            "last_inventory": state.get("last_inventory") or {},
            "migrated": state.get("migrated") or []}


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world = load_json(work / 'factory' / 'world.json')
    sealed = load_json(Path(__file__).resolve().parent / 'seal_355.json')[axis]
    scenarios = {}
    for path in sorted((work / 'factory' / 'scenarios').glob('*.jsonl')):
        scenarios[path.stem] = load_events(path)
    detail = {'endpoints': []}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm_state(simulate(world, events, sealed, detail))
        if art is None:
            continue
        snap = art.get('snapshot')
        if not isinstance(snap, dict):
            continue
        got = norm_state(snap.get('state') or {})
        ok = got == expected
        detail[name] = {'ok': ok}
    return detail

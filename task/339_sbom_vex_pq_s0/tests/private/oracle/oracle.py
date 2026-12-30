#!/usr/bin/env python3


from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65

STATUSES = ("affected", "not_affected", "fixed", "under_investigation")


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def ub64(text):
    return base64.b64decode(str(text).encode("ascii"))


def verify(pk_b64, message, sig_b64) -> bool:
    try:
        res = ml_dsa_65.verify(ub64(pk_b64), message, ub64(sig_b64))
        return True if res is None else bool(res)
    except Exception:
        return False


def key_tag(pk_b64):
    return hashlib.sha256(b"sb339-key:" + ub64(pk_b64)).hexdigest()[:16]


def parse_version(text):
    out = []
    for part in str(text).split("."):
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
        return parse_version(rng.get("min", "")) <= parse_version(
            rng.get("max", ""))
    except (ValueError, TypeError):
        return False


def range_covers(rng, version):
    try:
        return (parse_version(rng.get("min", "")) <= parse_version(version)
                <= parse_version(rng.get("max", "")))
    except (ValueError, TypeError):
        return False


def norm_components(components):
    return sorted([{"name": str(c.get("name", "")),
                    "version": str(c.get("version", "")),
                    "hash": str(c.get("hash", "")).lower()}
                   for c in components or []],
                  key=lambda x: (x["name"], x["version"], x["hash"]))


def norm_statements(statements):
    out = [{"vuln": str(s.get("vuln", "")),
            "component": str(s.get("component", "")),
            "status": str(s.get("status", "")),
            "min": str(s.get("min", "")), "max": str(s.get("max", ""))}
           for s in statements or []]
    return sorted(out, key=lambda x: (x["vuln"], x["component"],
                                      x["min"], x["max"], x["status"]))


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_events(path: Path):
    out = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
    return out


class Sim:
    def __init__(self, world):
        self.world = world
        self.st = {
            "vendor": str(world["vendor"]),
            "generation": int(world["generation"]),
            "suppliers": {str(t): {"pk": str(s["pk"]),
                                   "state": str(s.get("state", "active"))}
                          for t, s in world["suppliers"].items()},
            "sboms": {}, "vexes": [], "queries": [],
            "rejected": [], "applied": 0,
        }

    def _admin_ok(self, payload, ev):
        admin = self.world["admin"]
        return (str(ev.get("admin")) == str(admin["name"])
                and verify(str(admin["pk"]), canonical(payload),
                           str(ev.get("signature") or "")))

    def _supplier(self, st, signer):
        tag = str(signer.get("tag") or "")
        reg = st["suppliers"].get(tag)
        if reg is None or str(reg["pk"]) != str(signer.get("pk")):
            return None, "unknown supplier"
        if str(reg["state"]) != "active":
            return None, "retired supplier"
        return reg, None

    def _publish_sbom(self, st, ev):
        sbom_id = str(ev.get("sbom_id") or "")
        vendor = str(ev.get("vendor") or "")
        product = str(ev.get("product") or "")
        version = str(ev.get("version") or "")
        components = list(ev.get("components") or [])
        signed = dict(ev.get("signed") or {})
        if not sbom_id or not vendor or not product or not version:
            return "malformed sbom"
        if vendor != str(st["vendor"]):
            return "sbom vendor mismatch"
        reg, why = self._supplier(st, dict(ev.get("signer") or {}))
        if reg is None:
            return why
        if (str(signed.get("vendor")) != vendor
                or str(signed.get("product")) != product):
            return "sbom product binding mismatch"
        if norm_components(signed.get("components")) != norm_components(components):
            return "sbom component binding mismatch"
        seen = set()
        for c in norm_components(components):
            if not c["name"] or not c["version"]:
                return "bad component identity"
            if len(c["hash"]) != 64:
                return "bad component hash"
            try:
                bytes.fromhex(c["hash"])
            except ValueError:
                return "bad component hash"
            if (c["name"], c["version"]) in seen:
                return "duplicate component"
            seen.add((c["name"], c["version"]))
        payload = {"sbom_id": sbom_id, "vendor": str(signed.get("vendor")),
                   "product": str(signed.get("product")),
                   "version": str(signed.get("version")),
                   "components": norm_components(signed.get("components"))}
        if not verify(str(reg["pk"]), canonical(payload),
                      str(ev.get("signature") or "")):
            return "bad sbom signature"
        st["sboms"][sbom_id] = {
            "vendor": vendor, "product": product, "version": version,
            "components": norm_components(components),
            "digest": hashlib.sha256(canonical(payload)).hexdigest()}
        return None

    def _publish_vex(self, st, ev):
        vex_id = str(ev.get("vex_id") or "")
        vendor = str(ev.get("vendor") or "")
        product = str(ev.get("product") or "")
        version = str(ev.get("version") or "")
        statements = list(ev.get("statements") or [])
        signed = dict(ev.get("signed") or {})
        if not vex_id or not vendor or not product or not version:
            return "malformed vex"
        if vendor != str(st["vendor"]):
            return "vex vendor mismatch"
        reg, why = self._supplier(st, dict(ev.get("signer") or {}))
        if reg is None:
            return why
        for s in statements:
            if not range_ok({"min": s.get("min", ""), "max": s.get("max", "")}):
                return "bad vex range"
            if str(s.get("status")) not in STATUSES:
                return "bad vex status"
        if norm_statements(signed.get("statements")) != norm_statements(statements):
            return "vex statement binding mismatch"
        if (str(signed.get("vendor")) != vendor
                or str(signed.get("product")) != product):
            return "vex product binding mismatch"
        payload = {"vex_id": vex_id, "vendor": str(signed.get("vendor")),
                   "product": str(signed.get("product")),
                   "version": str(signed.get("version")),
                   "statements": norm_statements(signed.get("statements"))}
        if not verify(str(reg["pk"]), canonical(payload),
                      str(ev.get("signature") or "")):
            return "bad vex signature"
        st["vexes"].append({
            "vex_id": vex_id, "vendor": vendor, "product": product,
            "version": version, "statements": norm_statements(statements),
            "digest": hashlib.sha256(canonical(payload)).hexdigest()})
        return None

    def _query(self, st, ev):
        product = str(ev.get("product") or "")
        component = str(ev.get("component") or "")
        version = str(ev.get("version") or "")
        vuln = str(ev.get("vuln") or "")
        if not product or not component or not version or not vuln:
            return "malformed query"
        candidates = []
        for vex in st["vexes"]:
            if str(vex["product"]) != product:
                continue
            for s in vex["statements"]:
                if str(s["vuln"]) != vuln:
                    continue
                if str(s["component"]) != component and str(s["component"]) != "*":
                    continue
                if not range_covers({"min": s["min"], "max": s["max"]}, version):
                    continue
                candidates.append((parse_version(vex["version"]), s["status"]))
        status = "not_covered"
        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            status = candidates[0][1]
        st["queries"].append({"product": product, "component": component,
                              "version": version, "vuln": vuln,
                              "status": status})
        return None

    def _migrate(self, st, ev):
        new_vendor = str(ev.get("new_vendor") or "")
        generation = int(ev.get("generation", -1))
        retire = [str(x) for x in (ev.get("retire") or [])]
        enroll = list(ev.get("enroll") or [])
        payload = {"vendor": str(st["vendor"]), "new_vendor": new_vendor,
                   "generation": generation, "retire": retire,
                   "enroll": enroll}
        if not self._admin_ok(payload, ev):
            return "bad admin signature"
        if not new_vendor or new_vendor == str(st["vendor"]):
            return "migration vendor unchanged"
        if generation <= int(st["generation"]):
            return "migration rollback"
        staged = copy.deepcopy(st)
        for item in enroll:
            tag = str(item.get("tag") or "")
            pk = str(item.get("pk") or "")
            if key_tag(pk) != tag:
                return "bad supplier enrollment"
            old = staged["suppliers"].get(tag)
            if old is not None and str(old["pk"]) != pk:
                return "supplier tag collision"
            staged["suppliers"][tag] = {"pk": pk, "state": "active"}
        for tag in retire:
            if tag in staged["suppliers"]:
                staged["suppliers"][tag]["state"] = "retired"
        staged["vendor"] = new_vendor
        staged["generation"] = generation
        st.clear()
        st.update(staged)
        return None

    def apply(self, event):
        handlers = {"publish_sbom": self._publish_sbom,
                    "publish_vex": self._publish_vex,
                    "query": self._query, "migrate": self._migrate}
        handler = handlers.get(event.get("type"))
        if handler is None:
            self.st["rejected"].append({"why": "unknown event"})
            return
        work = copy.deepcopy(self.st)
        why = handler(work, event)
        if why is not None:
            self.st["rejected"].append({"why": str(why)})
            return
        work["applied"] += 1
        self.st = work

    def run(self, events):
        for event in events:
            if event.get("type") == "crash":
                continue
            self.apply(event)
        return self.st


def norm(st):
    return {
        "vendor": str(st["vendor"]), "generation": int(st["generation"]),
        "suppliers": {str(t): {"pk": str(v["pk"]), "state": str(v["state"])}
                      for t, v in st.get("suppliers", {}).items()},
        "sboms": {str(k): {"vendor": str(v["vendor"]),
                           "product": str(v["product"]),
                           "version": str(v["version"]),
                           "components": norm_components(v["components"]),
                           "digest": str(v["digest"])}
                  for k, v in st.get("sboms", {}).items()},
        "vexes": [{"vex_id": str(v["vex_id"]), "vendor": str(v["vendor"]),
                   "product": str(v["product"]), "version": str(v["version"]),
                   "statements": norm_statements(v["statements"]),
                   "digest": str(v["digest"])}
                  for v in st.get("vexes", [])],
        "queries": [{"product": str(q["product"]),
                     "component": str(q["component"]),
                     "version": str(q["version"]), "vuln": str(q["vuln"]),
                     "status": str(q["status"])}
                    for q in st.get("queries", [])],
        "rejected_count": len(st.get("rejected", [])),
        "applied": int(st.get("applied", 0)),
    }


def _load_axis(work: Path):
    world = load_json(work / "factory" / "world.json")
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        scenarios[path.stem] = load_events(path)
    return world, scenarios


def _state(art):
    snap = art.get("snapshot")
    return snap.get("state") if isinstance(snap, dict) else None


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, scenarios = _load_axis(work)
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(Sim(world).run(events))
        if art is None:
            continue
        state = _state(art)
        if state is None:
            continue
        try:
            got = norm(state)
        except (KeyError, TypeError, ValueError) as exc:
            continue
        ok = got == expected
        detail[name] = {'ok': ok, 'expected_rejected': expected['rejected_count'], 'got_rejected': got['rejected_count']}
    return detail

#!/usr/bin/env python3


from __future__ import annotations

import base64
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65


ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
OID_BASIC = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_SAN = "2.5.29.17"
OID_NAME_CONSTRAINTS = "2.5.29.30"
OID_CERT_POLICIES = "2.5.29.32"
OID_POLICY_CONSTRAINTS = "2.5.29.36"
KNOWN_CRITICAL = {OID_BASIC, OID_KEY_USAGE, OID_SAN, OID_NAME_CONSTRAINTS,
                  OID_CERT_POLICIES, OID_POLICY_CONSTRAINTS}
ATTRS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU"}


class Node:
    __slots__ = ("tag", "body", "raw")

    def __init__(self, tag, body, raw):
        self.tag = tag
        self.body = body
        self.raw = raw

    def items(self):
        return split(self.body)


def read(buf, pos=0):
    if pos + 2 > len(buf):
        raise ValueError("short header")
    start = pos
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("high tag")
    size = buf[pos + 1]
    pos += 2
    if size & 0x80:
        take = size & 0x7F
        if take == 0 or take > 4:
            raise ValueError("bad length")
        if pos + take > len(buf):
            raise ValueError("short length")
        size = int.from_bytes(buf[pos:pos + take], "big")
        pos += take
    if pos + size > len(buf):
        raise ValueError("short body")
    return Node(tag, bytes(buf[pos:pos + size]), bytes(buf[start:pos + size])), pos + size


def split(body):
    nodes, pos = [], 0
    while pos < len(body):
        node, pos = read(body, pos)
        nodes.append(node)
    return nodes


def only(raw):
    node, pos = read(raw, 0)
    if pos != len(raw):
        raise ValueError("trailing")
    return node


def integer(body):
    if not body:
        raise ValueError("int")
    return int.from_bytes(body, "big", signed=True)


def oid(body):
    if not body:
        raise ValueError("oid")
    parts = [body[0] // 40, body[0] % 40]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def as_bool(body):
    if len(body) != 1:
        raise ValueError("bool")
    return body[0] != 0


def as_bits(body):
    if not body:
        raise ValueError("bits")
    return bytes(body[1:]), body[0]


def as_time(tag, body):
    import calendar
    text = body.decode("ascii")
    if tag == 0x17:
        if len(text) != 13 or text[-1] != "Z":
            raise ValueError("utc")
        year = int(text[:2])
        year = 2000 + year if year < 50 else 1900 + year
        tail = text[2:12]
    elif tag == 0x18:
        if len(text) != 15 or text[-1] != "Z":
            raise ValueError("gen")
        year = int(text[:4])
        tail = text[4:14]
    else:
        raise ValueError("time tag")
    return calendar.timegm((year, int(tail[0:2]), int(tail[2:4]),
                            int(tail[4:6]), int(tail[6:8]), int(tail[8:10]),
                            0, 0, 0))


def alg_oid(node):
    if node.tag != 0x30:
        raise ValueError("alg")
    inner = node.items()
    if not inner:
        raise ValueError("alg empty")
    return oid(inner[0].body)


def read_name(node):
    if node.tag != 0x30:
        raise ValueError("name")
    text = []
    for rdn in node.items():
        if rdn.tag != 0x31:
            raise ValueError("rdn")
        for atv in rdn.items():
            parts = atv.items()
            if len(parts) != 2:
                raise ValueError("atv")
            attr = oid(parts[0].body)
            text.append(ATTRS.get(attr, attr) + "=" + parts[1].body.decode("utf-8"))
    if not text:
        raise ValueError("empty name")
    return node.raw, ",".join(text)


def read_extensions(node):
    if node.tag != 0xA3:
        raise ValueError("ext wrap")
    inner = split(node.body)
    if len(inner) != 1 or inner[0].tag != 0x30:
        raise ValueError("ext seq")
    result = {}
    for ext in inner[0].items():
        parts = ext.items()
        if len(parts) not in (2, 3):
            raise ValueError("ext shape")
        number = oid(parts[0].body)
        critical = False
        if len(parts) == 3:
            if parts[1].tag != 0x01:
                raise ValueError("ext crit")
            critical = as_bool(parts[1].body)
        if parts[-1].tag != 0x04:
            raise ValueError("ext value")
        result[number] = (critical, parts[-1].body)
    return result


def cert_view(cert_id, raw):
    top = only(raw)
    if top.tag != 0x30:
        raise ValueError("cert seq")
    outer = top.items()
    if len(outer) != 3:
        raise ValueError("cert outer")
    tbs, algorithm, signature = outer
    if tbs.tag != 0x30 or algorithm.tag != 0x30 or signature.tag != 0x03:
        raise ValueError("cert tags")
    sig_oid = alg_oid(algorithm)
    sig, pad = as_bits(signature.body)
    if pad:
        raise ValueError("sig pad")
    fields = tbs.items()
    pos = 0
    if fields and fields[0].tag == 0xA0:
        pos = 1
    if len(fields) < pos + 6:
        raise ValueError("tbs fields")
    serial = integer(fields[pos].body)
    pos += 1
    if alg_oid(fields[pos]) != sig_oid:
        raise ValueError("inner alg")
    pos += 1
    issuer_raw, issuer_name = read_name(fields[pos])
    pos += 1
    validity = fields[pos].items()
    pos += 1
    if len(validity) != 2:
        raise ValueError("validity")
    not_before = as_time(validity[0].tag, validity[0].body)
    not_after = as_time(validity[1].tag, validity[1].body)
    subject_raw, subject_name = read_name(fields[pos])
    pos += 1
    spki = fields[pos].items()
    pos += 1
    if len(spki) != 2 or spki[1].tag != 0x03:
        raise ValueError("spki")
    spki_alg = alg_oid(spki[0])
    public_key, pad = as_bits(spki[1].body)
    if pad:
        raise ValueError("pk pad")
    exts = read_extensions(fields[pos]) if pos < len(fields) else {}
    if pos + 1 < len(fields):
        raise ValueError("trailing")
    bc = {"ca": False, "path_len": None}
    if OID_BASIC in exts:
        node = only(exts[OID_BASIC][1])
        for field in node.items():
            if field.tag == 0x01:
                bc["ca"] = as_bool(field.body)
            elif field.tag == 0x02:
                bc["path_len"] = integer(field.body)
            else:
                raise ValueError("bc field")
    ku = set()
    if OID_KEY_USAGE in exts:
        node = only(exts[OID_KEY_USAGE][1])
        if node.tag != 0x03:
            raise ValueError("ku")
        bits, _pad = as_bits(node.body)
        for bit, label in ((0, "digitalSignature"), (5, "keyCertSign"),
                           (6, "cRLSign")):
            if bit // 8 < len(bits) and bits[bit // 8] & (0x80 >> (bit % 8)):
                ku.add(label)
    sans = []
    if OID_SAN in exts:
        node = only(exts[OID_SAN][1])
        for general in node.items():
            if general.tag == 0x82:
                sans.append(general.body.decode("ascii").lower())
    nc = None
    if OID_NAME_CONSTRAINTS in exts:
        node = only(exts[OID_NAME_CONSTRAINTS][1])
        permitted, excluded = [], []
        for group in node.items():
            if group.tag not in (0xA0, 0xA1):
                raise ValueError("nc field")
            bucket = permitted if group.tag == 0xA0 else excluded
            for subtree in split(group.body):
                fields2 = subtree.items()
                if not fields2:
                    raise ValueError("subtree")
                if fields2[0].tag == 0x82:
                    bucket.append(fields2[0].body.decode("ascii").lower())
        nc = {"permitted": permitted, "excluded": excluded}
    policies = []
    if OID_CERT_POLICIES in exts:
        node = only(exts[OID_CERT_POLICIES][1])
        for information in node.items():
            fields2 = information.items()
            if not fields2:
                raise ValueError("policy")
            policies.append(oid(fields2[0].body))
    pc = {}
    if OID_POLICY_CONSTRAINTS in exts:
        node = only(exts[OID_POLICY_CONSTRAINTS][1])
        for field in node.items():
            if field.tag == 0x80:
                pc["require_explicit"] = integer(field.body)
            elif field.tag == 0x81:
                pc["inhibit_mapping"] = integer(field.body)
            else:
                raise ValueError("pc field")
    unknown = sorted(number for number, (critical, _v) in exts.items()
                     if critical and number not in KNOWN_CRITICAL)
    return {
        "id": str(cert_id), "tbs_raw": tbs.raw, "sig_alg": sig_oid, "sig": sig,
        "serial": serial, "issuer_raw": issuer_raw, "issuer_name": issuer_name,
        "subject_raw": subject_raw, "subject_name": subject_name,
        "not_before": not_before, "not_after": not_after,
        "spki_alg": spki_alg, "public_key": public_key, "bc": bc, "ku": ku,
        "key_cert_sign": "keyCertSign" in ku, "san_dns": sorted(sans),
        "name_constraints": nc, "policies": sorted(policies),
        "policy_constraints": pc, "unknown_critical": unknown,
    }


def crl_view(crl_id, raw):
    top = only(raw)
    if top.tag != 0x30:
        raise ValueError("crl seq")
    outer = top.items()
    if len(outer) != 3:
        raise ValueError("crl outer")
    tbs, algorithm, signature = outer
    sig_oid = alg_oid(algorithm)
    sig, pad = as_bits(signature.body)
    if pad:
        raise ValueError("crl pad")
    fields = tbs.items()
    pos = 0
    if fields and fields[0].tag == 0x02:
        pos = 1
    if len(fields) < pos + 4:
        raise ValueError("crl fields")
    if alg_oid(fields[pos]) != sig_oid:
        raise ValueError("crl alg")
    pos += 1
    issuer_raw, issuer_name = read_name(fields[pos])
    pos += 1
    this_update = as_time(fields[pos].tag, fields[pos].body)
    pos += 1
    next_update = as_time(fields[pos].tag, fields[pos].body)
    pos += 1
    revoked = []
    if pos < len(fields) and fields[pos].tag == 0x30:
        for entry in fields[pos].items():
            parts = entry.items()
            if not parts:
                raise ValueError("revoked")
            revoked.append(integer(parts[0].body))
        pos += 1
    if pos != len(fields):
        raise ValueError("crl trailing")
    return {"id": str(crl_id), "tbs_raw": tbs.raw, "sig_alg": sig_oid,
            "sig": sig, "issuer_raw": issuer_raw, "issuer_name": issuer_name,
            "this_update": this_update, "next_update": next_update,
            "revoked": sorted(set(revoked))}


def dns_match(name, base):
    name = name.lower().rstrip(".")
    base = base.lower().rstrip(".")
    if not base:
        return False
    if base.startswith("."):
        return name.endswith(base)
    return name == base or name.endswith("." + base)


def verify_sig(pk, message, sig):
    try:
        result = ml_dsa_65.verify(pk, message, sig)
        return True if result is None else bool(result)
    except Exception:
        return False


class Sim:
    def __init__(self, world, factory):
        self.world = world
        self.factory = Path(factory)
        self.certs = {}
        self.crls = {}
        self.state = {
            "now": int(world["now"]),
            "epoch": 1,
            "trust_anchors": sorted(str(a) for a in world["trust_anchors"]),
            "initial_policies": sorted(str(p) for p in world["policies"]["initial"]),
            "decisions": {},
            "order": [],
            "accepted": [],
            "rejected": [],
            "migrations": [],
        }

    def _raw(self, relative):
        return (self.factory / relative).read_bytes()

    def cert(self, cert_id):
        if cert_id not in self.certs:
            entry = self.world["certificates"][cert_id]
            self.certs[cert_id] = cert_view(cert_id, self._raw(entry["file"]))
        return self.certs[cert_id]

    def anchor(self, anchor_id):
        key = "@" + anchor_id
        if key not in self.certs:
            entry = self.world["anchors"][anchor_id]
            self.certs[key] = cert_view(anchor_id, self._raw(entry["file"]))
        return self.certs[key]

    def crl(self, crl_id):
        if crl_id not in self.crls:
            entry = self.world["crls"][crl_id]
            self.crls[crl_id] = crl_view(crl_id, self._raw(entry["file"]))
        return self.crls[crl_id]

    def run(self, events):
        for event in events:
            if event.get("type") == "crash":
                continue
            self.handle(event)
        return self.state

    def handle(self, event):
        kind = event.get("type")
        if kind == "validate":
            self.validate(event)
        elif kind == "migrate":
            anchors = sorted(str(a) for a in event["anchors"])
            self.state["trust_anchors"] = anchors
            self.state["epoch"] += 1
            self.state["migrations"].append({"epoch": self.state["epoch"],
                                             "anchors": anchors})
        else:
            self.state["rejected"].append({"request_id": "", "reason": "unknown_event"})

    def finish(self, rid, record):
        self.state["decisions"][rid] = record
        self.state["order"].append(rid)
        if record["status"] == "accepted":
            self.state["accepted"].append(rid)
        else:
            self.state["rejected"].append({"request_id": rid,
                                           "reason": record["reason"]})

    def validate(self, event):
        rid = str(event.get("request_id"))
        if rid in self.state["decisions"]:
            self.finish(rid, {"status": "rejected", "reason": "duplicate_request",
                              "leaf_subject": "", "leaf_serial": 0,
                              "anchor": str(event.get("anchor")), "chain_len": 0})
            return
        record = {"status": "rejected", "reason": "malformed", "leaf_subject": "",
                  "leaf_serial": 0, "anchor": str(event.get("anchor")),
                  "chain_len": 0}
        try:
            chain_ids = [str(x) for x in event["chain"]]
            anchor_id = str(event["anchor"])
            if not chain_ids:
                raise ValueError("empty chain")
            chain = [self.cert(i) for i in chain_ids]
            anchor = self.anchor(anchor_id)
        except Exception:
            self.finish(rid, record)
            return
        record["leaf_subject"] = chain[0]["subject_name"]
        record["leaf_serial"] = chain[0]["serial"]
        record["chain_len"] = len(chain)
        why = self.check(chain, anchor, anchor_id, event)
        if why is None:
            record["status"] = "accepted"
            record["reason"] = ""
        else:
            record["reason"] = why
        self.finish(rid, record)

    def check(self, chain, anchor, anchor_id, event):
        now = int(self.state["now"])
        if anchor_id not in self.state["trust_anchors"]:
            return "untrusted_anchor"
        issuers = chain[1:] + [anchor]
        for cert, issuer in zip(chain, issuers):
            if cert["sig_alg"] != ML_DSA_65 or issuer["spki_alg"] != ML_DSA_65:
                return "bad_algorithm"
        for cert in chain:
            if now < cert["not_before"]:
                return "not_yet_valid"
        for cert in chain:
            if now > cert["not_after"]:
                return "expired"
        for cert in chain:
            if cert["unknown_critical"]:
                return "unknown_critical"
        for cert, issuer in zip(chain, issuers):
            if cert["issuer_raw"] != issuer["subject_raw"]:
                return "issuer_mismatch"
            if not issuer["bc"]["ca"]:
                return "basic_constraints"
            if not issuer["key_cert_sign"]:
                return "basic_constraints"
        for cert, issuer in zip(chain, issuers):
            if not verify_sig(issuer["public_key"], cert["tbs_raw"], cert["sig"]):
                return "bad_signature"
        for index in range(1, len(chain)):
            limit = chain[index]["bc"]["path_len"]
            if limit is not None:
                below = sum(1 for j in range(1, index) if chain[j]["bc"]["ca"])
                if below > int(limit):
                    return "path_len_exceeded"
        for index in range(1, len(chain)):
            nc = chain[index]["name_constraints"]
            if not nc:
                continue
            for lower in range(index):
                for name in chain[lower]["san_dns"]:
                    if any(dns_match(name, base) for base in nc["excluded"]):
                        return "name_constraint"
                    if nc["permitted"] and not any(
                            dns_match(name, base) for base in nc["permitted"]):
                        return "name_constraint"
        publication = str(event.get("crl_publication") or "")
        table = dict(self.world.get("crl_publications", {}).get(publication) or {})
        for index, cert in enumerate(chain):
            issuer = issuers[index]
            crl_id = table.get(issuer["subject_name"])
            if not crl_id:
                continue
            crl = self.crl(crl_id)
            if crl["issuer_raw"] != issuer["subject_raw"]:
                return "bad_crl_signature"
            if crl["sig_alg"] != ML_DSA_65 or issuer["spki_alg"] != ML_DSA_65:
                return "bad_crl_signature"
            if not verify_sig(issuer["public_key"], crl["tbs_raw"], crl["sig"]):
                return "bad_crl_signature"
            if now < crl["this_update"] or now > crl["next_update"]:
                return "crl_stale"
            if cert["serial"] in crl["revoked"]:
                return "revoked"
        policies = event.get("policies") or self.state["initial_policies"]
        valid = set(str(p) for p in policies)
        explicit = None
        for cert in reversed(chain):
            pc = cert["policy_constraints"]
            if pc.get("require_explicit") is not None:
                value = int(pc["require_explicit"])
                explicit = value if explicit is None else min(explicit, value)
            declared = set(cert["policies"])
            if declared:
                valid = valid & declared
            elif explicit is not None:
                return "policy_violation"
        if not valid:
            return "policy_violation"
        return None


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_events(path):
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def snapshot_state(artifact):
    snap = artifact.get("snapshot")
    if not isinstance(snap, dict):
        return None
    return snap.get("state")


def expected_states(factory, world):
    scenarios = {}
    for path in sorted((Path(factory) / "scenarios").glob("*.jsonl")):
        events = load_events(path)
        scenarios[path.stem] = (events, Sim(world, factory).run(events))
    return scenarios


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    factory = work / 'factory'
    world = load_json(factory / 'world.json')
    scenarios = expected_states(factory, world)
    detail = {}
    for name, (events, expected) in scenarios.items():
        if name not in active:
            continue
        artifact = artifacts.get(name)
        if artifact is None:
            continue
        state = snapshot_state(artifact)
        if state is None:
            continue
        same = state == expected
        detail[name] = {'ok': same, 'expected_accepted': expected['accepted'], 'got_accepted': state.get('accepted')}
    return detail

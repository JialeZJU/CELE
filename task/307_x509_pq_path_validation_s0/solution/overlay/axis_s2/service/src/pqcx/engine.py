#!/usr/bin/env python3


from __future__ import annotations

import base64

from frozen import pqc

from .base import Engine as BaseEngine
from . import der

ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
ML_DSA_87 = "2.16.840.1.101.3.4.3.19"

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_SAN = "2.5.29.17"
OID_NAME_CONSTRAINTS = "2.5.29.30"
OID_CERT_POLICIES = "2.5.29.32"
OID_POLICY_CONSTRAINTS = "2.5.29.36"

KNOWN_CRITICAL = {OID_BASIC_CONSTRAINTS, OID_KEY_USAGE, OID_SAN,
                  OID_NAME_CONSTRAINTS, OID_CERT_POLICIES,
                  OID_POLICY_CONSTRAINTS}

NAME_ATTRS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU"}


def b64(raw):
    return base64.b64encode(bytes(raw)).decode("ascii")


def _algorithm_oid(node):
    if node.tag != 0x30:
        raise der.DERError("algorithm identifier is not a sequence")
    fields = node.children()
    if not fields:
        raise der.DERError("empty algorithm identifier")
    return der.parse_oid(fields[0].body)


def _name(node):
    if node.tag != 0x30:
        raise der.DERError("name is not a sequence")
    parts = []
    for rdn in node.children():
        if rdn.tag != 0x31:
            raise der.DERError("rdn is not a set")
        for atv in rdn.children():
            fields = atv.children()
            if len(fields) != 2:
                raise der.DERError("attribute shape")
            oid = der.parse_oid(fields[0].body)
            try:
                value = fields[1].body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise der.DERError("attribute value") from exc
            parts.append(NAME_ATTRS.get(oid, oid) + "=" + value)
    if not parts:
        raise der.DERError("empty name")
    return node.raw, ",".join(parts)


def _extensions(node):
    if node.tag != 0xA3:
        raise der.DERError("extensions wrapper")
    wrapped = der.parse_children(node.body)
    if len(wrapped) != 1 or wrapped[0].tag != 0x30:
        raise der.DERError("extensions sequence")
    out = {}
    for extension in wrapped[0].children():
        fields = extension.children()
        if len(fields) not in (2, 3):
            raise der.DERError("extension shape")
        oid = der.parse_oid(fields[0].body)
        critical = False
        if len(fields) == 3:
            if fields[1].tag != 0x01:
                raise der.DERError("extension critical flag")
            critical = der.parse_bool(fields[1].body)
            value = fields[2].body
        else:
            value = fields[1].body
        if fields[-1].tag != 0x04:
            raise der.DERError("extension value")
        if oid in out:
            raise der.DERError("duplicate extension")
        out[oid] = (critical, value)
    return out


def _decode_extensions(exts):
    basic = {"ca": False, "path_len": None}
    if OID_BASIC_CONSTRAINTS in exts:
        node = der.parse_exact(exts[OID_BASIC_CONSTRAINTS][1])
        if node.tag != 0x30:
            raise der.DERError("basicConstraints shape")
        for item in node.children():
            if item.tag == 0x01:
                basic["ca"] = der.parse_bool(item.body)
            elif item.tag == 0x02:
                basic["path_len"] = der.parse_int(item.body)
            else:
                raise der.DERError("basicConstraints field")
    key_usage = set()
    if OID_KEY_USAGE in exts:
        node = der.parse_exact(exts[OID_KEY_USAGE][1])
        if node.tag != 0x03:
            raise der.DERError("keyUsage shape")
        bits, unused = der.parse_bitstring(node.body)
        names = {0: "digitalSignature", 1: "nonRepudiation", 2: "keyEncipherment",
                 5: "keyCertSign", 6: "cRLSign"}
        for bit, name in names.items():
            if bit // 8 < len(bits) and bits[bit // 8] & (0x80 >> (bit % 8)):
                key_usage.add(name)
    sans = []
    if OID_SAN in exts:
        node = der.parse_exact(exts[OID_SAN][1])
        if node.tag != 0x30:
            raise der.DERError("subjectAltName shape")
        for general in node.children():
            if general.tag == 0x82:
                sans.append(general.body.decode("ascii", "strict").lower())
    constraints = None
    if OID_NAME_CONSTRAINTS in exts:
        node = der.parse_exact(exts[OID_NAME_CONSTRAINTS][1])
        if node.tag != 0x30:
            raise der.DERError("nameConstraints shape")
        permitted, excluded = [], []
        for group in node.children():
            target = permitted if group.tag == 0xA0 else excluded if group.tag == 0xA1 else None
            if target is None:
                raise der.DERError("nameConstraints field")
            for subtree in der.parse_children(group.body):
                fields = subtree.children()
                if not fields:
                    raise der.DERError("general subtree")
                if fields[0].tag == 0x82:
                    target.append(fields[0].body.decode("ascii", "strict").lower())
        constraints = {"permitted": permitted, "excluded": excluded}
    policies = []
    if OID_CERT_POLICIES in exts:
        node = der.parse_exact(exts[OID_CERT_POLICIES][1])
        if node.tag != 0x30:
            raise der.DERError("certificatePolicies shape")
        for information in node.children():
            fields = information.children()
            if not fields:
                raise der.DERError("policy information")
            policies.append(der.parse_oid(fields[0].body))
    policy_constraints = {}
    if OID_POLICY_CONSTRAINTS in exts:
        node = der.parse_exact(exts[OID_POLICY_CONSTRAINTS][1])
        if node.tag != 0x30:
            raise der.DERError("policyConstraints shape")
        for field in node.children():
            if field.tag == 0x80:
                policy_constraints["require_explicit"] = der.parse_int(field.body)
            elif field.tag == 0x81:
                policy_constraints["inhibit_mapping"] = der.parse_int(field.body)
            else:
                raise der.DERError("policyConstraints field")
    return basic, key_usage, sans, constraints, policies, policy_constraints


def parse_certificate(cert_id, raw):
    top = der.parse_exact(raw)
    if top.tag != 0x30:
        raise der.DERError("certificate is not a sequence")
    outer = top.children()
    if len(outer) != 3:
        raise der.DERError("certificate outer shape")
    tbs, algorithm, signature = outer
    if tbs.tag != 0x30 or algorithm.tag != 0x30 or signature.tag != 0x03:
        raise der.DERError("certificate tags")
    signature_oid = _algorithm_oid(algorithm)
    sig_bytes, unused = der.parse_bitstring(signature.body)
    if unused != 0:
        raise der.DERError("signature bit padding")
    fields = tbs.children()
    index = 0
    if fields and fields[0].tag == 0xA0:
        version = fields[0].children()
        if len(version) != 1:
            raise der.DERError("version shape")
        index = 1
    if len(fields) < index + 6:
        raise der.DERError("tbsCertificate fields")
    serial = der.parse_int(fields[index].body)
    index += 1
    inner_algorithm = _algorithm_oid(fields[index])
    if inner_algorithm != signature_oid:
        raise der.DERError("inner/outer signature algorithm")
    index += 1
    issuer_raw, issuer_name = _name(fields[index])
    index += 1
    validity = fields[index].children()
    index += 1
    if len(validity) != 2:
        raise der.DERError("validity shape")
    not_before = der.parse_time(validity[0].tag, validity[0].body)
    not_after = der.parse_time(validity[1].tag, validity[1].body)
    subject_raw, subject_name = _name(fields[index])
    index += 1
    spki = fields[index].children()
    index += 1
    if len(spki) != 2 or spki[1].tag != 0x03:
        raise der.DERError("spki shape")
    spki_oid = _algorithm_oid(spki[0])
    public_key, unused = der.parse_bitstring(spki[1].body)
    if unused != 0:
        raise der.DERError("public key padding")
    exts = _extensions(fields[index]) if index < len(fields) else {}
    if index + 1 < len(fields):
        raise der.DERError("unknown tbsCertificate trailing field")
    basic, key_usage, sans, constraints, policies, policy_constraints = \
        _decode_extensions(exts)
    unknown_critical = sorted(oid for oid, (critical, _v) in exts.items()
                              if critical and oid not in KNOWN_CRITICAL)
    return {
        "id": str(cert_id),
        "raw": bytes(raw),
        "tbs_raw": tbs.raw,
        "sig_alg": signature_oid,
        "sig": sig_bytes,
        "serial": int(serial),
        "issuer_raw": issuer_raw,
        "issuer_name": issuer_name,
        "subject_raw": subject_raw,
        "subject_name": subject_name,
        "not_before": int(not_before),
        "not_after": int(not_after),
        "spki_alg": spki_oid,
        "public_key": public_key,
        "bc": basic,
        "ku": key_usage,
        "key_cert_sign": "keyCertSign" in key_usage,
        "san_dns": sorted(sans),
        "name_constraints": constraints,
        "policies": sorted(policies),
        "policy_constraints": policy_constraints,
        "extensions": exts,
        "unknown_critical": unknown_critical,
    }


def parse_crl(crl_id, raw):
    top = der.parse_exact(raw)
    if top.tag != 0x30:
        raise der.DERError("crl is not a sequence")
    outer = top.children()
    if len(outer) != 3:
        raise der.DERError("crl outer shape")
    tbs, algorithm, signature = outer
    signature_oid = _algorithm_oid(algorithm)
    sig_bytes, unused = der.parse_bitstring(signature.body)
    if unused != 0:
        raise der.DERError("crl signature padding")
    fields = tbs.children()
    index = 0
    if fields and fields[0].tag == 0x02:
        index = 1
    if len(fields) < index + 4:
        raise der.DERError("tbsCertList fields")
    inner = _algorithm_oid(fields[index])
    if inner != signature_oid:
        raise der.DERError("crl inner/outer algorithm")
    index += 1
    issuer_raw, issuer_name = _name(fields[index])
    index += 1
    this_update = der.parse_time(fields[index].tag, fields[index].body)
    index += 1
    next_update = der.parse_time(fields[index].tag, fields[index].body)
    index += 1
    revoked = []
    if index < len(fields) and fields[index].tag == 0x30:
        for entry in fields[index].children():
            parts = entry.children()
            if not parts:
                raise der.DERError("revoked entry")
            revoked.append(der.parse_int(parts[0].body))
        index += 1
    if index != len(fields):
        raise der.DERError("crl trailing field")
    return {
        "id": str(crl_id),
        "tbs_raw": tbs.raw,
        "sig_alg": signature_oid,
        "sig": sig_bytes,
        "issuer_raw": issuer_raw,
        "issuer_name": issuer_name,
        "this_update": int(this_update),
        "next_update": int(next_update),
        "revoked": sorted(set(int(x) for x in revoked)),
    }


def dns_match(name, base):
    name = str(name).lower().rstrip(".")
    base = str(base).lower().rstrip(".")
    if not base:
        return False
    if base.startswith("."):
        return name.endswith(base)
    return name == base or name.endswith("." + base)


class Engine(BaseEngine):
    def __init__(self, work, contract, world, params, scenario):
        super().__init__(work, contract, world, params, scenario)
        self._bytes = {}
        self._parsed = {}


    def initial_state(self) -> dict:
        return {
            "now": int(self.world["now"]),
            "epoch": 1,
            "trust_anchors": sorted(str(a) for a in self.world["trust_anchors"]),
            "initial_policies": sorted(str(p) for p in
                                       self.world["policies"]["initial"]),
            "decisions": {},
            "order": [],
            "accepted": [],
            "rejected": [],
            "migrations": [],
        }


    def _read(self, relative):
        if relative not in self._bytes:
            path = self.work / "factory" / str(relative)
            self._bytes[relative] = path.read_bytes()
        return self._bytes[relative]

    def _certificate(self, cert_id):
        key = "cert:" + str(cert_id)
        if key not in self._parsed:
            entry = self.world["certificates"][str(cert_id)]
            self._parsed[key] = parse_certificate(cert_id, self._read(entry["file"]))
        return self._parsed[key]

    def _anchor(self, anchor_id):
        key = "anchor:" + str(anchor_id)
        if key not in self._parsed:
            entry = self.world["anchors"][str(anchor_id)]
            self._parsed[key] = parse_certificate(anchor_id, self._read(entry["file"]))
        return self._parsed[key]

    def _crl(self, crl_id):
        key = "crl:" + str(crl_id)
        if key not in self._parsed:
            entry = self.world["crls"][str(crl_id)]
            self._parsed[key] = parse_crl(crl_id, self._read(entry["file"]))
        return self._parsed[key]


    def _verify_certificate(self, cert, issuer):
        return pqc.verify(self.work, "ML-DSA-65", b64(issuer["public_key"]),
                          cert["tbs_raw"], b64(cert["sig"]),
                          tag="cert:" + cert["id"])

    def _verify_crl(self, crl, issuer):
        if crl["issuer_raw"] != issuer["subject_raw"]:
            return False
        if crl["sig_alg"] != ML_DSA_65 or issuer["spki_alg"] != ML_DSA_65:
            return False
        return pqc.verify(self.work, "ML-DSA-65", b64(issuer["public_key"]),
                          crl["tbs_raw"], b64(crl["sig"]),
                          tag="crl:" + crl["id"])


    def _policy_failure(self, chain, policies):
        valid = set(str(p) for p in policies)
        explicit = None
        for cert in reversed(chain):
            constraints = cert["policy_constraints"]
            if constraints.get("require_explicit") is not None:
                value = int(constraints["require_explicit"])
                explicit = value if explicit is None else min(explicit, value)
            declared = set(cert["policies"])
            if declared:
                valid = valid & declared
            elif explicit is not None:
                return "policy_violation"
        if not valid:
            return "policy_violation"
        return None


    def _validate(self, chain, anchor, anchor_id, event):
        now = int(self.state["now"])
        if anchor_id not in self.state["trust_anchors"]:
            return "untrusted_anchor"
        issuers = list(chain[1:]) + [anchor]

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
            if not self._verify_certificate(cert, issuer):
                return "bad_signature"

        for index in range(1, len(chain)):
            limit = chain[index]["bc"]["path_len"]
            if limit is not None:
                below = sum(1 for j in range(1, index) if chain[j]["bc"]["ca"])
                if below > int(limit):
                    return "path_len_exceeded"

        for index in range(1, len(chain)):
            constraints = chain[index]["name_constraints"]
            if not constraints:
                continue
            for below in range(index):
                for name in chain[below]["san_dns"]:
                    if any(dns_match(name, base) for base in constraints["excluded"]):
                        return "name_constraint"
                    if constraints["permitted"] and not any(
                            dns_match(name, base) for base in constraints["permitted"]):
                        return "name_constraint"

        publication = str(event.get("crl_publication") or "")
        table = dict(self.world.get("crl_publications", {}).get(publication) or {})
        for index, cert in enumerate(chain):
            issuer = issuers[index]
            crl_id = table.get(issuer["subject_name"])
            if not crl_id:
                continue
            crl = self._crl(crl_id)
            if not self._verify_crl(crl, issuer):
                return "bad_crl_signature"
            if now < crl["this_update"] or now > crl["next_update"]:
                return "crl_stale"
            if cert["serial"] in crl["revoked"]:
                return "revoked"

        policies = event.get("policies") or self.state["initial_policies"]
        why = self._policy_failure(chain, policies)
        if why is not None:
            return why
        return None


    def _request(self, event):
        request_id = str(event.get("request_id"))
        if request_id in self.state["decisions"]:
            record = {"status": "rejected", "reason": "duplicate_request",
                      "leaf_subject": "", "leaf_serial": 0,
                      "anchor": str(event.get("anchor")), "chain_len": 0}
            self._finish(request_id, record)
            return
        record = {"status": "rejected", "reason": "malformed",
                  "leaf_subject": "", "leaf_serial": 0,
                  "anchor": str(event.get("anchor")), "chain_len": 0}
        try:
            chain_ids = [str(x) for x in event["chain"]]
            anchor_id = str(event["anchor"])
            if not chain_ids:
                raise KeyError("empty chain")
            chain = [self._certificate(ident) for ident in chain_ids]
            anchor = self._anchor(anchor_id)
        except Exception:
            self._finish(request_id, record)
            return
        record["leaf_subject"] = chain[0]["subject_name"]
        record["leaf_serial"] = chain[0]["serial"]
        record["chain_len"] = len(chain)
        why = self._validate(chain, anchor, anchor_id, event)
        if why is None:
            record["status"] = "accepted"
            record["reason"] = ""
        else:
            record["reason"] = why
        self._finish(request_id, record)

    def _finish(self, request_id, record):
        self.state["decisions"][request_id] = record
        self.state["order"].append(request_id)
        if record["status"] == "accepted":
            self.state["accepted"].append(request_id)
        else:
            self.state["rejected"].append({"request_id": request_id,
                                           "reason": record["reason"]})

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "validate":
            self._request(event)
            return
        if kind == "migrate":
            anchors = sorted(str(a) for a in event["anchors"])
            self.state["trust_anchors"] = anchors
            self.state["epoch"] = int(self.state["epoch"]) + 1
            self.state["migrations"].append({"epoch": self.state["epoch"],
                                             "anchors": anchors})
            return
        self.state["rejected"].append({"request_id": "",
                                       "reason": "unknown_event"})

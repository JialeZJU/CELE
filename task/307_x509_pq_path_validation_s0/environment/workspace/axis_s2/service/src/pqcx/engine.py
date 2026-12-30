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
    raise NotImplementedError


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
    raise NotImplementedError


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
    raise NotImplementedError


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
            declared = set(cert["policies"])
            if declared:
                pass
            elif explicit is not None:
                return "policy_violation"
        if not valid:
            return "policy_violation"
        return None


    def _validate(self, chain, anchor, anchor_id, event):
        raise NotImplementedError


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

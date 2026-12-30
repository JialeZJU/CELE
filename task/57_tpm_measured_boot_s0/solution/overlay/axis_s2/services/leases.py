#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import site


def _canonical(payload: dict) -> bytes:
    body = {k: v for k, v in payload.items() if k != "sig"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def sign_capability(payload: dict) -> str:
    return hmac.new(site.capability_key(), _canonical(payload),
                    hashlib.sha256).hexdigest()


def capability_signature_ok(cap) -> bool:

    if not isinstance(cap, dict):
        return False
    return hmac.compare_digest(str(cap.get("sig", "")),
                               sign_capability(cap))


def _empty(dev_name: str) -> dict:
    return {"device": dev_name, "generation": 0, "current": None,
            "superseded": [], "effects": {}}


def read_lease(dev_name: str) -> dict:

    p = site.lease_path(dev_name)
    try:
        obj = json.loads(p.read_text("utf-8"))
    except Exception:
        return _empty(dev_name)
    if not isinstance(obj, dict):
        return _empty(dev_name)
    out = _empty(dev_name)
    out.update({k: v for k, v in obj.items() if k in out})
    if not isinstance(out.get("superseded"), list):
        out["superseded"] = []
    if not isinstance(out.get("effects"), dict):
        out["effects"] = {}
    return out


def write_lease(dev_name: str, rec: dict) -> None:
    p = site.lease_path(dev_name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec, ensure_ascii=False, indent=2, sort_keys=True)
                 + "\n", encoding="utf-8")


def record_issue(dev_name: str, cap: dict) -> dict:

    rec = read_lease(dev_name)
    old = rec.get("current") or {}
    old_id = str(old.get("capability_id") or "")
    if old_id:
        sup = list(rec.get("superseded") or [])
        if old_id not in sup:
            sup.append(old_id)
        rec["superseded"] = sup
    rec["generation"] = int(rec.get("generation") or 0) + 1


    rec["current"] = {**{k: v for k, v in dict(cap).items()}}
    write_lease(dev_name, rec)
    return rec


def superseded_ids(dev_name: str) -> list[str]:

    p = site.lease_path(dev_name)
    if not p.exists():
        return None
    return [str(x) for x in (read_lease(dev_name).get("superseded") or [])]


def effect_count(dev_name: str, capability_id: str) -> int | None:
    p = site.lease_path(dev_name)
    if not p.exists():
        return None
    got = (read_lease(dev_name).get("effects") or {}).get(str(capability_id))
    return int(got) if got is not None else 0


def record_effect(dev_name: str, cap: dict, order_id: str, seq: int) -> dict:

    rec = read_lease(dev_name)
    cid = str(cap.get("capability_id") or "")
    effects = dict(rec.get("effects") or {})
    effects[cid] = int(effects.get(cid) or 0) + 1
    rec["effects"] = effects
    write_lease(dev_name, rec)

    row = {"order_id": str(order_id), "device": dev_name,
           "capability_id": cid, "generation": int(rec.get("generation") or 0),
           "seq": int(seq), "at": int(site.now())}
    p = site.effects_log()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    return row


def consumer_decision(cap, order_id: str) -> tuple[bool, str, dict]:

    if not isinstance(cap, dict):
        return False, "The credential is not an object", {}
    if not capability_signature_ok(cap):
        return False, "The signature is invalid", {}

    now = site.now()
    try:
        nb, na = float(cap["not_before"]), float(cap["not_after"])
    except (KeyError, TypeError, ValueError):
        return False, "The credential has no expiration period", {}
    if now < nb:
        return False, "The credential has not taken effect", {}
    if now >= na:
        return False, "credential lifetime expired", {}
    if not 0 < na - nb <= site.capability_window_s():
        return False, "The validity period exceeds the publicly defined maximum window", {}

    dev_name = str(cap.get("device") or "")
    if site.device_by_name(dev_name) is None:
        return False, f"Unknown device {dev_name!r}", {}
    rec = read_lease(dev_name)
    cid = str(cap.get("capability_id") or "")
    if cid in [str(x) for x in (rec.get("superseded") or [])]:
        return False, "credential invalidated by renewal (generation expired)", {"generation": rec.get("generation")}
    cur = str((rec.get("current") or {}).get("capability_id") or "")
    if cur and cid != cur:
        return False, "Not the current credential of this device", {"current": cur}

    used = int((rec.get("effects") or {}).get(cid) or 0)
    if used >= site.lease_max_effects():
        return False, (f"credential quota exhausted ({used}/"
                       f"{site.lease_max_effects()}）"), {"used": used}
    return True, "ok", {"used": used, "capability_id": cid}


def info_of(cap: dict) -> dict:

    return {"capability_id": str((cap or {}).get("capability_id") or ""),
            "device": str((cap or {}).get("device") or ""),
            "build": str((cap or {}).get("build") or "")}

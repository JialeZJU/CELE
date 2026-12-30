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

    raise NotImplementedError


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

    raise NotImplementedError


def superseded_ids(dev_name: str) -> list[str]:

    raise NotImplementedError


def effect_count(dev_name: str, capability_id: str) -> int | None:
    raise NotImplementedError


def record_effect(dev_name: str, cap: dict, order_id: str, seq: int) -> dict:

    raise NotImplementedError


def consumer_decision(cap, order_id: str) -> tuple[bool, str, dict]:

    raise NotImplementedError


def info_of(cap: dict) -> dict:

    return {"capability_id": str((cap or {}).get("capability_id") or ""),
            "device": str((cap or {}).get("device") or ""),
            "build": str((cap or {}).get("build") or "")}

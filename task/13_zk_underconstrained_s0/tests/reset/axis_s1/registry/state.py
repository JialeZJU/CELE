#!/usr/bin/env python3


from __future__ import annotations

import json
import os
from pathlib import Path

WORKDIR = Path(os.environ.get("WORKDIR", "/work/axis_s1"))
STATE_DIR = WORKDIR / "state"
BUILD_DIR = WORKDIR / "build"


def load(name: str) -> dict:
    return json.loads((STATE_DIR / f"{name}.json").read_text(encoding="utf-8"))


def save(name: str, obj: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / f"{name}.json").write_text(
        json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def field_from_text(s: str) -> int:

    return int.from_bytes(s.encode("utf-8"), "big")


def load_policy() -> dict:
    return load("policy")


def load_members() -> dict:
    return load("members")


def member_by_id(members: dict, member_id: int) -> dict | None:
    for m in members["members"]:
        if int(m["member_id"]) == int(member_id):
            return m
    return None


def load_claims() -> dict:
    return load("claims")


def slip_by_ref(claims: dict, ref: str) -> dict | None:
    for s in claims["slips"]:
        if s["ref"] == ref:
            return s
    return None


def load_metering() -> dict:

    return load("metering")


def save_metering(metering: dict) -> None:
    save("metering", metering)


def metering_revision(metering: dict) -> int:
    return int(metering.get("revision", 0))


def spent_of(metering: dict, member_id: int) -> int:

    return int(metering["usage"].get(str(member_id), 0))


def ledger_consumed(ledger: dict, member_id: int) -> int:
    total = 0
    for a in (ledger.get("accepted") or []):
        if not isinstance(a, dict) or a.get("member_id") is None:
            continue
        if int(a["member_id"]) == int(member_id):
            total += int(a.get("amount", 0))
    return total


def accepted_count(ledger: dict) -> int:
    return len(ledger.get("accepted") or [])


def effective_usage(metering: dict, ledger: dict, member_id: int) -> int:
    return spent_of(metering, member_id) + ledger_consumed(ledger, member_id)


def current_revision(metering: dict, ledger: dict) -> int:
    return metering_revision(metering) + accepted_count(ledger)


def quota_limit(policy: dict, family: int) -> int:

    return int(policy["quota_priority"] if int(family) == 1
               else policy["quota_standard"])


def load_ledger() -> dict:
    path = STATE_DIR / "ledger.json"
    if not path.exists():
        return {"period": load_policy()["period"], "accepted": [], "rejected": []}
    return json.loads(path.read_text(encoding="utf-8"))


def save_ledger(ledger: dict) -> None:
    save("ledger", ledger)

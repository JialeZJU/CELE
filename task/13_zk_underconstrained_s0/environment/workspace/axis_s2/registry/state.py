#!/usr/bin/env python3


from __future__ import annotations

import json
import os
from pathlib import Path

WORKDIR = Path(os.environ.get("WORKDIR", "/work/axis_s2"))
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


def spent_of(metering: dict, member_id: int) -> int:
    return int(metering["usage"].get(str(member_id), 0))


def load_revocations() -> dict:

    return load("revocations")


def revoked_ids(revocations: dict) -> set[int]:
    return {int(e["member_id"]) for e in (revocations.get("revoked") or [])}


def roots_of(policy: dict) -> list[dict]:
    return list(policy.get("roster_roots") or [])


def root_gen(policy: dict, root: str) -> int | None:

    for e in roots_of(policy):
        if str(e["root"]) == str(root):
            return int(e["gen"])
    return None


def valid_root_gens(policy: dict, epoch: int) -> set[int]:

    out = set()
    for e in roots_of(policy):
        until = e.get("valid_until_epoch")
        if until is None or int(epoch) <= int(until):
            out.add(int(e["gen"]))
    return out


def load_ledger() -> dict:
    path = STATE_DIR / "ledger.json"
    if not path.exists():
        return {"period": load_policy()["period"], "accepted": [], "rejected": []}
    return json.loads(path.read_text(encoding="utf-8"))


def save_ledger(ledger: dict) -> None:
    save("ledger", ledger)

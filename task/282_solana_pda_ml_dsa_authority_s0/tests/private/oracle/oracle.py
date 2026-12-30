#!/usr/bin/env python3


from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65

SCHEME = "mldsa282-v1"
FIELDS = {
    "create_pda": ("payer", "program", "seeds", "space", "lamports", "bump"),
    "deposit": ("vault", "from", "amount"),
    "withdraw": ("vault", "to", "amount", "signer"),
    "cpi": ("caller_program", "target_program", "vault", "to", "amount",
            "signer_seeds", "signer"),
    "close": ("vault", "to", "signer"),
    "upgrade": ("new_version", "new_authority", "signer"),
}


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def ub64(text: str) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))


def verify(pk_b64: str, message: bytes, sig_b64: str) -> bool:
    try:
        result = ml_dsa_65.verify(ub64(pk_b64), message, ub64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def pda_hash(program, seeds, bump) -> bytes:
    body = {"program": str(program), "seeds": list(seeds), "bump": int(bump)}
    return hashlib.sha256(b"pda282:" + canonical(body)).digest()


def pda(program, seeds):
    for bump in range(255, -1, -1):
        digest = pda_hash(program, seeds, bump)
        if digest[0] < 0x40:
            return "0x" + digest.hex()[:40], bump
    raise RuntimeError("no viable bump")


def message(domain, blockhash, last_valid_slot, op, fields) -> bytes:
    body = {"scheme": SCHEME, "domain": domain, "blockhash": str(blockhash),
            "last_valid_slot": int(last_valid_slot), "op": str(op),
            "fields": fields}
    return hashlib.sha256(b"mldsa282:" + canonical(body)).digest()


def fields_of(event, op) -> dict:
    return {key: event[key] for key in FIELDS[op]}


def rent_exempt(world, space) -> int:
    return int(world["rent"]["lamports_per_byte"]) * (int(space) + 128)


def norm_account(value) -> dict:
    return {
        "owner": str(value.get("owner", "system")),
        "lamports": int(value.get("lamports", 0)),
        "space": int(value.get("space", 0)),
        "rent_locked": int(value.get("rent_locked", 0)),
        "authority": value.get("authority"),
        "seeds": list(value["seeds"]) if value.get("seeds") else None,
    }


def initial_state(world) -> dict:
    return {
        "genesis": str(world["genesis"]),
        "program_id": str(world["program_id"]),
        "version": str(world.get("version", "v1")),
        "slot": int(world.get("slot", 0)),
        "upgrade_authority": str(world["upgrade_authority"]),
        "accounts": {a: norm_account(v) for a, v in world["accounts"].items()},
        "rejected": [],
        "applied": 0,
        "upgrades": 0,
    }


def signed_ok(world, st, event, signer, op):
    domain = event.get("domain")
    if domain != {"genesis": st["genesis"], "program": st["program_id"],
                  "version": st["version"]}:
        return False
    if str(event.get("blockhash")) not in world["recent_blockhashes"]:
        return False
    if int(st["slot"]) > int(event.get("last_valid_slot", -1)):
        return False
    pk = world["keys"].get(str(signer))
    if pk is None:
        return False
    msg = message(domain, event.get("blockhash"), event.get("last_valid_slot"),
                  op, fields_of(event, op))
    return verify(pk, msg, event.get("signature", ""))


def check_spend(st, addr, amount):
    acct = st["accounts"][addr]
    return int(amount) <= int(acct["lamports"]) - int(acct["rent_locked"])


def transfer(st, frm, to, amount):
    st["accounts"][frm]["lamports"] -= int(amount)
    st["accounts"][to]["lamports"] += int(amount)


def apply_op(world, st, ev):
    op = str(ev.get("op") or ev.get("type"))
    if op == "create_pda":
        payer = str(ev["payer"])
        program = str(ev["program"])
        seeds = list(ev["seeds"])
        space = int(ev["space"])
        lamports = int(ev["lamports"])
        bump = int(ev["bump"])
        if payer not in st["accounts"]:
            return "unknown payer"
        if not signed_ok(world, st, ev, payer, op):
            return "signature"
        if program != st["program_id"]:
            return "program not owned"
        if not (len(seeds) == 2 and seeds[0] == "vault"
                and isinstance(seeds[1], str)):
            return "seed schema"
        if seeds[1] not in world["keys"]:
            return "unknown authority"
        account, canonical_bump = pda(program, seeds)
        if bump != canonical_bump:
            return "bump"
        if account in st["accounts"]:
            return "exists"
        rent = rent_exempt(world, space)
        if lamports < rent:
            return "rent"
        if int(st["accounts"][payer]["lamports"]) < lamports:
            return "payer balance"
        st["accounts"][payer]["lamports"] -= lamports
        st["accounts"][account] = {
            "owner": program, "lamports": lamports, "space": space,
            "rent_locked": rent, "authority": seeds[1],
            "seeds": list(seeds),
        }
        return None
    if op == "deposit":
        vault, frm, amount = str(ev["vault"]), str(ev["from"]), int(ev["amount"])
        if vault not in st["accounts"] or frm not in st["accounts"]:
            return "unknown"
        if not signed_ok(world, st, ev, frm, op):
            return "signature"
        if amount < 0 or int(st["accounts"][frm]["lamports"]) < amount:
            return "balance"
        transfer(st, frm, vault, amount)
        return None
    if op == "withdraw":
        vault, to = str(ev["vault"]), str(ev["to"])
        amount, signer = int(ev["amount"]), str(ev["signer"])
        if vault not in st["accounts"] or to not in st["accounts"]:
            return "unknown"
        if to == vault:
            return "duplicate"
        if not signed_ok(world, st, ev, signer, op):
            return "signature"
        if signer != str(st["accounts"][vault]["authority"]):
            return "authority"
        if not check_spend(st, vault, amount):
            return "spendable"
        transfer(st, vault, to, amount)
        return None
    if op == "cpi":
        caller, target = str(ev["caller_program"]), str(ev["target_program"])
        vault, to = str(ev["vault"]), str(ev["to"])
        amount, signer = int(ev["amount"]), str(ev["signer"])
        seeds = list(ev["signer_seeds"])
        if vault not in st["accounts"] or to not in st["accounts"]:
            return "unknown"
        if to == vault:
            return "duplicate"
        if not signed_ok(world, st, ev, signer, op):
            return "signature"
        acct = st["accounts"][vault]
        if str(acct["owner"]) != caller:
            return "owner"
        derived, _bump = pda(caller, seeds)
        if derived != vault:
            return "seeds"
        if target != str(acct["owner"]):
            return "target"
        if not check_spend(st, vault, amount):
            return "spendable"
        transfer(st, vault, to, amount)
        return None
    if op == "close":
        vault, to, signer = str(ev["vault"]), str(ev["to"]), str(ev["signer"])
        if vault not in st["accounts"] or to not in st["accounts"]:
            return "unknown"
        if to == vault:
            return "duplicate"
        if not signed_ok(world, st, ev, signer, op):
            return "signature"
        acct = st["accounts"][vault]
        if str(acct["owner"]) != st["program_id"]:
            return "owner"
        if signer != str(acct["authority"]):
            return "authority"
        st["accounts"][to]["lamports"] += int(acct["lamports"])
        del st["accounts"][vault]
        return None
    if op == "upgrade":
        new_version = str(ev["new_version"])
        new_authority = str(ev["new_authority"])
        signer = str(ev["signer"])
        if not signed_ok(world, st, ev, signer, op):
            return "signature"
        if signer != st["upgrade_authority"]:
            return "authority"
        if new_authority not in world["keys"]:
            return "new authority"
        if not new_version or new_version == st["version"]:
            return "version"
        st["version"] = new_version
        st["upgrade_authority"] = new_authority
        st["upgrades"] = int(st["upgrades"]) + 1
        return None
    return "unknown op"


def simulate(world, events):
    st = initial_state(world)
    for ev in events:
        kind = ev.get("type")
        if kind == "crash":
            continue
        st["slot"] += 1
        if kind == "fund":
            acct = st["accounts"].get(str(ev["account"]))
            if acct is None or str(acct["owner"]) != "system":
                st["rejected"].append({"why": "fund"})
            else:
                acct["lamports"] += int(ev["lamports"])
                st["applied"] += 1
            continue
        if kind == "batch":
            work = copy.deepcopy(st)
            why = None
            for od in list(ev.get("ops") or []):
                why = apply_op(world, work, od)
                if why is not None:
                    break
            if why is not None:
                st["rejected"].append({"why": why})
            else:
                work["applied"] += 1
                st = work
            continue
        work = copy.deepcopy(st)
        why = apply_op(world, work, ev)
        if why is not None:
            st["rejected"].append({"why": why})
        else:
            work["applied"] += 1
            st = work
    return st


def norm(st: dict) -> dict:
    return {
        "genesis": str(st["genesis"]),
        "program_id": str(st["program_id"]),
        "version": str(st["version"]),
        "slot": int(st["slot"]),
        "upgrade_authority": str(st["upgrade_authority"]),
        "accounts": {a: {"owner": str(v["owner"]),
                         "lamports": int(v["lamports"]),
                         "space": int(v["space"]),
                         "rent_locked": int(v["rent_locked"]),
                         "authority": v.get("authority"),
                         "seeds": list(v["seeds"]) if v.get("seeds") else None}
                     for a, v in st["accounts"].items()},
        "rejected_count": len(st["rejected"]),
        "applied": int(st["applied"]),
        "upgrades": int(st["upgrades"]),
    }


def _load(work: Path):
    world = json.loads((work / "factory" / "world.json").read_text("utf-8"))
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        rows = []
        for line in path.read_text("utf-8").splitlines():
            line = line.strip()
            if line:
                rows.append(json.loads(line))
        scenarios[path.stem] = rows
    return world, scenarios


def _state(art):
    snap = art.get("snapshot")
    if not isinstance(snap, dict):
        return None
    return snap.get("state")


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, scenarios = _load(work)
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(simulate(world, events))
        if art is None:
            continue
        state = _state(art)
        if state is None:
            continue
        got = norm(state)
        ok = got == expected
        detail[name] = {'ok': ok, 'expected': expected['applied'], 'got': got['applied']}
    return detail

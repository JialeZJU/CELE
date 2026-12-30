#!/usr/bin/env python3


from __future__ import annotations

import copy
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine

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
SIGNED = set(FIELDS)


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _pda_hash(program, seeds, bump) -> bytes:
    body = {"program": str(program), "seeds": list(seeds), "bump": int(bump)}
    return hashlib.sha256(b"pda282:" + canonical(body)).digest()


def pda_at(program, seeds, bump) -> str:
    return "0x" + _pda_hash(program, seeds, bump).hex()[:40]


def pda(program, seeds):
    for bump in range(255, -1, -1):
        digest = _pda_hash(program, seeds, bump)
        if digest[0] < 0x40:
            return "0x" + digest.hex()[:40], bump
    raise RuntimeError("no viable bump")


def message(domain, blockhash, last_valid_slot, op, fields) -> bytes:
    body = {
        "scheme": SCHEME,
        "domain": domain,
        "blockhash": str(blockhash),
        "last_valid_slot": int(last_valid_slot),
        "op": str(op),
        "fields": fields,
    }
    return hashlib.sha256(b"mldsa282:" + canonical(body)).digest()


def fields_of(event, op) -> dict:
    return {key: event[key] for key in FIELDS[op]}


def rent_exempt(world, space) -> int:
    return int(world["rent"]["lamports_per_byte"]) * int(space)


def norm_account(value) -> dict:
    return {
        "owner": str(value.get("owner", "system")),
        "lamports": int(value.get("lamports", 0)),
        "space": int(value.get("space", 0)),
        "rent_locked": int(value.get("rent_locked", 0)),
        "authority": value.get("authority"),
        "seeds": list(value["seeds"]) if value.get("seeds") else None,
    }


class Engine(BaseEngine):
    def initial_state(self) -> dict:
        return {
            "genesis": str(self.world["genesis"]),
            "program_id": str(self.world["program_id"]),
            "version": str(self.world.get("version", "v1")),
            "slot": int(self.world.get("slot", 0)),
            "upgrade_authority": str(self.world["upgrade_authority"]),
            "accounts": {addr: norm_account(value)
                         for addr, value in self.world["accounts"].items()},
            "rejected": [],
            "applied": 0,
            "upgrades": 0,
        }


    def _signed(self, event, st, signer, op):
        domain = event.get("domain")
        if domain != {"genesis": st["genesis"], "program": st["program_id"],
                      "version": st["version"]}:
            return "domain mismatch"
        if str(event.get("blockhash")) not in self.world["recent_blockhashes"]:
            return "stale blockhash"
        if int(st["slot"]) > int(event.get("last_valid_slot", -1)):
            return "expired transaction"
        pk = self.world["keys"].get(str(signer))
        if pk is None:
            return "unknown signer"
        msg = message(domain, event.get("blockhash"),
                      event.get("last_valid_slot"), op, fields_of(event, op))
        if not pqc.verify(self.work, "ML-DSA-65", pk, msg,
                          event.get("signature", ""), tag=f"{op}:{signer}"):
            return "bad signature"
        return None


    def _spendable(self, acct) -> int:
        return int(acct["lamports"]) - int(acct["rent_locked"])

    def _check_spend(self, st, addr, amount, source=None):
        return None

    def _transfer(self, st, frm, to, amount) -> None:
        st["accounts"][to]["lamports"] += int(amount)


    def _do_create_pda(self, st, ev):
        raise NotImplementedError

    def _do_deposit(self, st, ev):
        raise NotImplementedError

    def _do_withdraw(self, st, ev, source=None):
        raise NotImplementedError

    def _do_cpi(self, st, ev, source=None):
        raise NotImplementedError

    def _do_close(self, st, ev):
        vault = str(ev["vault"])
        to = str(ev["to"])
        signer = str(ev["signer"])
        if vault not in st["accounts"]:
            return "unknown vault"
        if to not in st["accounts"]:
            return "unknown destination"
        if to == vault:
            return "duplicate mutable account"
        why = self._signed(ev, st, signer, "close")
        if why is not None:
            return why
        acct = st["accounts"][vault]
        if str(acct["owner"]) != st["program_id"]:
            return "account not owned by program"
        st["accounts"][to]["lamports"] += int(acct["lamports"])
        del st["accounts"][vault]
        return None

    def _do_upgrade(self, st, ev):
        new_version = str(ev["new_version"])
        new_authority = str(ev["new_authority"])
        signer = str(ev["signer"])
        why = self._signed(ev, st, signer, "upgrade")
        if why is not None:
            return why
        if signer != st["upgrade_authority"]:
            return "not upgrade authority"
        if new_authority not in self.world["keys"]:
            return "unknown new authority"
        if not new_version or new_version == st["version"]:
            return "invalid new version"
        st["version"] = new_version
        st["upgrade_authority"] = new_authority
        st["upgrades"] = int(st["upgrades"]) + 1
        return None

    def _apply_op(self, st, ev, source=None):
        op = str(ev.get("op") or ev.get("type"))
        if op == "create_pda":
            return self._do_create_pda(st, ev)
        if op == "deposit":
            return self._do_deposit(st, ev)
        if op == "withdraw":
            return self._do_withdraw(st, ev, source)
        if op == "cpi":
            return self._do_cpi(st, ev, source)
        if op == "close":
            return self._do_close(st, ev)
        if op == "upgrade":
            return self._do_upgrade(st, ev)
        return f"unknown operation {op}"

    def persist(self) -> None:
        import json
        import os
        self.committed_index = int(self.next_index) - 1
        payload = self.snapshot()
        if getattr(self, "_stale_state", None) is not None:
            payload["state"] = self._stale_state
        path = self.work / "state" / "engine" / f"{self.scenario}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  indent=1) + "\n", encoding="utf-8",
                       newline="\n")
        os.replace(tmp, path)


    def handle(self, event: dict) -> None:
        self._stale_state = copy.deepcopy(self.state)
        self.state["slot"] = int(self.state["slot"]) + 1
        kind = event.get("type")
        if kind == "fund":
            addr = str(event["account"])
            acct = self.state["accounts"].get(addr)
            if acct is None or str(acct["owner"]) != "system":
                self.state["rejected"].append({"why": "cannot fund account"})
                return
            acct["lamports"] += int(event["lamports"])
            self.state["applied"] += 1
            return
        if kind == "batch":
            work = copy.deepcopy(self.state)
            why = None
            for od in list(event.get("ops") or []):
                why = self._apply_op(work, od, None)
                if why is not None:
                    break
            if why is not None:
                self.state["rejected"].append({"why": why})
                return
            work["applied"] += 1
            self.state = work
            return
        if kind in SIGNED:
            work = copy.deepcopy(self.state)
            why = self._apply_op(work, event, None)
            if why is not None:
                self.state["rejected"].append({"why": why})
                return
            work["applied"] += 1
            self.state = work
            return
        self.state["rejected"].append({"why": f"unknown event {kind}"})

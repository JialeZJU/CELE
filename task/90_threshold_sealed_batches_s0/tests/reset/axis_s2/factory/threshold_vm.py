from __future__ import annotations

import json
import os
import struct
from pathlib import Path

RECORD_STRUCT = struct.Struct(">IIQ")


class ThresholdAbort(Exception):
    pass


def _h(*parts) -> int:
    import hashlib
    return int.from_bytes(
        hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).digest(), "big")


def h_to_int(*parts) -> int:
    return _h(*parts)


def h_to_group(eon: dict, *parts) -> int:

    g, q, p = eon["group"]["g"], eon["group"]["q"], eon["group"]["p"]
    return pow(g, _h(*parts) % q, p)


def _keystream(seed: int, n: int) -> bytes:
    import hashlib
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{seed}|{i}".encode()).digest()
        i += 1
    return out[:n]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def load_eon(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_keypers(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def canonical_epoch_id(eon: dict, batch: dict) -> str:

    return f"{eon['eon_id']}/{int(batch['chain'])}/{int(batch['epoch_no'])}"


def encrypt(eon: dict, epoch_id: str, record: bytes) -> dict:

    p, q, g = eon["group"]["p"], eon["group"]["q"], eon["group"]["g"]
    r = _h("fc90/enc/r", epoch_id, record.hex()) % q
    C = pow(g, r, p)
    shared = pow(int(eon["public_key"]), r, p)
    key = _h("fc90/kdf", epoch_id, shared)
    ct = _xor(record, _keystream(key, len(record)))
    tag = _h("fc90/tag", epoch_id, key, ct.hex())
    return {"epoch": epoch_id, "C": C, "ct": ct.hex(), "tag": tag,
            "record_hash": _h("fc90/rec", record)}


def record_hash(record: bytes) -> int:
    return _h("fc90/rec", record)


def decryption_share(eon: dict, ctx: dict, epoch_id: str, index: int,
                     secret_share: int) -> dict:

    p, q, g = eon["group"]["p"], eon["group"]["q"], eon["group"]["g"]
    C = int(ctx["C"])
    D = pow(C, int(secret_share), p)
    k = _h("fc90/dleq/nonce", epoch_id, ctx["tag"], index) % q
    R1 = pow(g, k, p)
    R2 = pow(C, k, p)
    e = _h("fc90/dleq/e", epoch_id, ctx["tag"], index, R1, R2) % q
    s = (k + e * int(secret_share)) % q
    return {"index": int(index), "value": D, "proof": {"e": e, "s": s}}


def verify_share(eon: dict, ctx: dict, epoch_id: str, index: int, dshare: dict) -> bool:

    p, q, g = eon["group"]["p"], eon["group"]["q"], eon["group"]["g"]
    try:
        if int(dshare.get("index")) != int(index):
            return False
        pub = int(eon["keyper_public_shares"][str(index)])
        D = int(dshare["value"])
        e = int(dshare["proof"]["e"])
        s = int(dshare["proof"]["s"])
    except (KeyError, TypeError, ValueError):
        return False
    C = int(ctx["C"])
    if not (1 < D < p):
        return False
    R1 = pow(g, s, p) * pow(pow(pub, e, p), p - 2, p) % p
    R2 = pow(C, s, p) * pow(pow(D, e, p), p - 2, p) % p
    return _h("fc90/dleq/e", epoch_id, ctx["tag"], index, R1, R2) % q == e


def lagrange_key(eon: dict, dshares: list) -> int:

    p, q = eon["group"]["p"], eon["group"]["q"]
    pts = {}
    for d in dshares:
        pts[int(d["index"])] = int(d["value"])
    if not pts:
        raise ThresholdAbort("Without any shares, reconstruction is impossible")
    out = 1
    for i, yi in pts.items():
        num = 1
        den = 1
        for j in pts:
            if j == i:
                continue
            num = num * (-j) % q
            den = den * (i - j) % q
        lam = num * pow(den, q - 2, q) % q
        out = out * pow(yi, lam, p) % p
    return out


def decrypt(ctx: dict, epoch_id: str, key_material: int) -> bytes:

    key = _h("fc90/kdf", epoch_id, int(key_material))
    return _xor(bytes.fromhex(ctx["ct"]), _keystream(key, len(ctx["ct"]) // 2))


def tag_ok(ctx: dict, epoch_id: str, key_material: int) -> bool:

    key = _h("fc90/kdf", epoch_id, int(key_material))
    return _h("fc90/tag", epoch_id, key, ctx["ct"]) == int(ctx["tag"])


def pack_record(order_no: int, seq: int, amount: int) -> bytes:
    return RECORD_STRUCT.pack(int(order_no), int(seq), int(amount))


def unpack_record(b: bytes) -> tuple:
    return RECORD_STRUCT.unpack(bytes(b))


class Chain:


    EMPTY = {"admitted": {}, "seals": {}, "ciphertexts": {}, "opened": {},
             "executed": [], "refunds": {}, "settled": [], "accounts": {}}

    def __init__(self, work, obj: dict | None = None):
        self.work = Path(work)
        o = obj if obj is not None else json.loads(json.dumps(self.EMPTY))
        self._d = json.loads(json.dumps(o))

    @classmethod
    def load(cls, work) -> "Chain":
        p = Path(work) / "state" / "chain.json"
        if not p.exists():
            raise ThresholdAbort(f"Authority chain status not found: {p} (run seed / stack_up)")
        return cls(work, json.loads(p.read_text(encoding="utf-8")))

    def to_json(self) -> dict:
        return json.loads(json.dumps(self._d))

    def save(self) -> None:
        p = self.work / "state" / "chain.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._d, ensure_ascii=False, indent=1) + "\n",
                       encoding="utf-8", newline="\n")
        os.replace(tmp, p)

    def snapshot(self) -> dict:
        return json.loads(json.dumps(self._d))

    def restore(self, snap: dict) -> None:
        self._d = json.loads(json.dumps(snap))


    def admitted(self, order: str) -> dict:
        return dict(self._d["admitted"].get(str(order)) or {})

    def seal(self, batch: str) -> dict:
        return dict(self._d["seals"].get(str(batch)) or {})

    def ctx_of(self, order: str) -> dict:
        return dict(self._d["ciphertexts"].get(str(order)) or {})

    def executed(self) -> list:
        return [dict(e) for e in self._d["executed"]]

    def executions_of(self, batch: str) -> list:
        return [dict(e) for e in self._d["executed"] if str(e.get("batch")) == str(batch)]

    def refunds(self) -> dict:
        return dict(self._d["refunds"])

    def settled(self) -> list:
        return list(self._d["settled"])

    def accounts(self) -> dict:
        return dict(self._d["accounts"])


    def publish_opened(self, batch: str, records: dict) -> None:

        self._d["opened"][str(batch)] = {str(k): str(v) for k, v in records.items()}

    def execute(self, batch: str, order: str, position: int, owner: str,
                amount: int) -> None:

        amount = int(amount)
        if amount < 0:
            raise ThresholdAbort(f"Execution amount is negative: {amount}")
        bal = int(self._d["accounts"].get(str(owner), 0))
        if bal < amount:
            raise ThresholdAbort(
                f"{owner} settlement balance insufficient: {bal} < {amount} (order {order})")
        self._d["accounts"][str(owner)] = bal - amount
        self._d["executed"].append({"batch": str(batch), "order": str(order),
                                    "position": int(position), "owner": str(owner),
                                    "amount": amount})

    def refund(self, order: str, amount: int, reason: str) -> None:
        self._d["refunds"][str(order)] = {"amount": int(amount), "reason": str(reason)}

    def settle(self, batch: str) -> None:
        if str(batch) not in self._d["settled"]:
            self._d["settled"].append(str(batch))


def build_initial_chain(work, eon: dict, scenarios: dict) -> Chain:

    ch = Chain(work, None)
    o = ch._d
    o["accounts"] = {u: int(v) for u, v in (scenarios.get("accounts") or {}).items()}
    for od in scenarios["orders"]:
        b = scenarios["batches"][od["batch"]]
        eid = canonical_epoch_id(eon, b)
        rec = bytes.fromhex(od["record"])
        ctx = encrypt(eon, eid, rec)
        o["ciphertexts"][str(od["id"])] = ctx
        o["admitted"][str(od["id"])] = {
            "batch": str(od["batch"]), "owner": str(od["owner"]),
            "seq": int(od["seq"]), "deposit": int(od.get("deposit", 0)),
            "record_hash": record_hash(rec), "epoch_id": eid}
    for name, b in scenarios["batches"].items():
        o["seals"][str(name)] = {
            "epoch_id": canonical_epoch_id(eon, b),
            "members": [str(x) for x in b["members"]],
            "commit": [str(x) for x in b["commit"]],
            "height": int(b["seal_height"]),
            "state": str(b["seal_state"])}
    return ch

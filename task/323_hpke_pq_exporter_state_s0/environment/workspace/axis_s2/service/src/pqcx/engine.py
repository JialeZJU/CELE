#!/usr/bin/env python3

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json

from pqcrypto.kem import ml_kem_768

from .base import Engine as BaseEngine

KEM_ID = 0x0020
KDF_ID = 0x0001
AEAD_ID = 0x0001
SUITE = (b"HPKE" + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big")
         + AEAD_ID.to_bytes(2, "big"))
NK = 32
NN = 12
NH = 32

def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def sha_raw(raw: bytes) -> str:
    return hashlib.sha256(bytes(raw)).hexdigest()

def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()

def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]

def labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + SUITE + label + ikm)

def labeled_expand(prk: bytes, label: bytes, info: bytes,
                   length: int) -> bytes:
    return _expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + SUITE
                   + label + info, length)

def key_schedule(mode: int, info: bytes, psk_id: bytes, psk: bytes,
                 shared_secret: bytes):
    psk_id_hash = labeled_extract(b"", b"psk_id_hash", psk_id)
    info_hash = labeled_extract(b"", b"info_hash", info)
    context = bytes([int(mode)]) + psk_id_hash + info_hash
    secret = labeled_extract(shared_secret, b"secret", psk)
    key = labeled_expand(secret, b"key", context, NK)
    base_nonce = labeled_expand(secret, b"base_nonce", context, NN)
    exporter_secret = labeled_expand(secret, b"exp", context, NH)
    return key, base_nonce, exporter_secret

def seq_nonce(base: bytes, seq: int) -> bytes:
    nonce = bytearray(base)
    value = int(seq)
    for i in range(8):
        nonce[len(nonce) - 1 - i] ^= (value >> (8 * i)) & 0xFF
    return bytes(nonce)

def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(key, b"ks" + nonce + counter.to_bytes(4, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]

def aead_open(key: bytes, nonce: bytes, aad: bytes, sealed: bytes):
    if len(sealed) < 16:
        return None
    ct, tag = sealed[:-16], sealed[-16:]
    expected = hmac.new(key, b"tag" + nonce + aad + ct,
                        hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        return None
    stream = _keystream(key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))

def exporter_value(secret: bytes, context: bytes, label: bytes,
                   length: int) -> bytes:
    info = (b"hpke-exporter" + len(context).to_bytes(2, "big") + context
            + b"\x00" + label)
    return _expand(secret, info, int(length))

class Engine(BaseEngine):
    def initial_state(self) -> dict:
        keys = {name: str(spec["key_id"])
                for name, spec in self.world["keys"].items()}
        return {
            "recipient": str(self.world["recipient"]),
            "sender": str(self.world["sender"]),
            "mode": int(self.world["mode"]),
            "info": str(self.world["info_hex"]),
            "psk_id": str(self.world["psk_id"]),
            "generation": int(self.world["generation"]),
            "current_key": str(self.world["current_key"]),
            "keys": keys,
            "contexts": {},
            "rejected": [],
            "applied": 0,
        }

    def _frozen(self) -> dict:
        return json.loads((self.work / "factory" / "hpke_keys.json")
                          .read_text(encoding="utf-8"))

    def _psk(self) -> bytes:
        return bytes.fromhex(str(self._frozen()["psk"]))

    def _sk(self, key_name: str) -> bytes:
        return base64.b64decode(
            str(self._frozen()["keys"][key_name]["sk"]).encode("ascii"))

    def _current_key_id(self, st) -> str:
        return str(st["keys"][st["current_key"]])

    def _ctx_ok(self, st, cid):
        ctx = st["contexts"].get(cid)
        if ctx is None:
            return None, "unknown context"
        return ctx, None

    def _do_open(self, st, ev) -> str | None:
        raise NotImplementedError

    def _do_export(self, st, ev) -> str | None:
        raise NotImplementedError

    def _do_seal(self, st, ev) -> str | None:
        raise NotImplementedError

    def _do_rotate(self, st, ev) -> str | None:
        raise NotImplementedError

    def persist(self) -> None:
        import json
        import os
        self.committed_index = int(self.next_index) - 1
        payload = self.snapshot()
        state = copy.deepcopy(self.state)
        state["contexts"] = {}
        payload["state"] = state
        path = self.work / "state" / "engine" / f"{self.scenario}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  indent=1) + "\n", encoding="utf-8",
                       newline="\n")
        os.replace(tmp, path)

    def handle(self, event: dict) -> None:
        handlers = {"open": self._do_open, "export": self._do_export,
                    "seal": self._do_seal, "rotate": self._do_rotate}
        handler = handlers.get(event.get("type"))
        if handler is None:
            self.state["rejected"].append({"why": "unknown event"})
            return
        work = copy.deepcopy(self.state)
        why = handler(work, event)
        if why is not None:
            self.state["rejected"].append({"why": str(why)})
            return
        work["applied"] += 1
        self.state = work

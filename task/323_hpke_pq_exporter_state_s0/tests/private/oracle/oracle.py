#!/usr/bin/env python3


from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
from pathlib import Path

from pqcrypto.kem import ml_kem_768


KEM_ID = 0x0020
KDF_ID = 0x0001
AEAD_ID = 0x0001
SUITE = (b"HPKE" + KEM_ID.to_bytes(2, "big") + KDF_ID.to_bytes(2, "big")
         + AEAD_ID.to_bytes(2, "big"))
NK, NN, NH = 32, 12, 32


def sha_raw(raw: bytes) -> str:
    return hashlib.sha256(bytes(raw)).hexdigest()


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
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


def key_schedule(mode, info, psk_id, psk, shared_secret):
    psk_id_hash = labeled_extract(b"", b"psk_id_hash", psk_id)
    info_hash = labeled_extract(b"", b"info_hash", info)
    context = bytes([int(mode)]) + psk_id_hash + info_hash
    secret = labeled_extract(shared_secret, b"secret", psk)
    return (labeled_expand(secret, b"key", context, NK),
            labeled_expand(secret, b"base_nonce", context, NN),
            labeled_expand(secret, b"exp", context, NH))


def seq_nonce(base, seq):
    nonce = bytearray(base)
    value = int(seq)
    for i in range(8):
        nonce[len(nonce) - 1 - i] ^= (value >> (8 * i)) & 0xFF
    return bytes(nonce)


def _keystream(key, nonce, length):
    out, counter = b"", 0
    while len(out) < length:
        out += hmac.new(key, b"ks" + nonce + counter.to_bytes(4, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]


def aead_open(key, nonce, aad, sealed):
    if len(sealed) < 16:
        return None
    ct, tag = sealed[:-16], sealed[-16:]
    expected = hmac.new(key, b"tag" + nonce + aad + ct,
                        hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        return None
    stream = _keystream(key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


def exporter_value(secret, context, label, length):
    info = (b"hpke-exporter" + len(context).to_bytes(2, "big") + context
            + b"\x00" + label)
    return _expand(secret, info, int(length))


def ub64(text):
    return base64.b64decode(str(text).encode("ascii"))


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_events(path: Path):
    out = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
    return out


class Sim:
    def __init__(self, world, frozen):
        self.world = world
        self.frozen = frozen
        self.psk = bytes.fromhex(str(frozen["psk"]))
        self.st = {
            "recipient": str(world["recipient"]),
            "sender": str(world["sender"]),
            "mode": int(world["mode"]),
            "info": str(world["info_hex"]),
            "psk_id": str(world["psk_id"]),
            "generation": int(world["generation"]),
            "current_key": str(world["current_key"]),
            "keys": {name: str(spec["key_id"])
                     for name, spec in world["keys"].items()},
            "contexts": {},
            "rejected": [],
            "applied": 0,
        }

    def _sk(self, key_name):
        return ub64(self.frozen["keys"][key_name]["sk"])

    def _ctx_ok(self, st, cid):
        ctx = st["contexts"].get(cid)
        if ctx is None:
            return None, "unknown context"
        if (int(ctx["generation"]) != int(st["generation"])
                or str(ctx["key_id"]) != str(st["keys"][st["current_key"]])):
            return None, "context key rotated"
        return ctx, None

    def _do_open(self, st, ev):
        cid = str(ev.get("context_id") or "")
        if not cid:
            return "missing context id"
        if cid in st["contexts"]:
            return "context already exists"
        key_id = str(ev.get("key_id") or "")
        if key_id != str(st["keys"][st["current_key"]]):
            return "recipient key id mismatch"
        try:
            mode = int(ev["mode"])
        except (KeyError, TypeError, ValueError):
            return "malformed mode"
        if mode != int(self.world["mode"]):
            return "mode mismatch"
        mode = int(self.world["mode"])
        info = bytes.fromhex(str(ev.get("info_hex") or ""))
        world_info = bytes.fromhex(str(self.world["info_hex"]))
        if info != world_info:
            return "info mismatch"
        if hashlib.sha256(info).hexdigest() != str(ev.get("info_hash") or ""):
            return "info hash mismatch"
        info = world_info
        psk_id = str(ev.get("psk_id") or "")
        psk = bytes.fromhex(str(ev.get("psk_hex") or ""))
        if mode == 1:
            if psk_id != str(self.world["psk_id"]) or psk != self.psk:
                return "psk mismatch"
            psk = self.psk
        else:
            psk = b""
        try:
            enc = ub64(str(ev.get("enc") or ""))
        except Exception:
            return "malformed encapsulation"
        try:
            ss = ml_kem_768.decaps(self._sk(st["current_key"]), enc)
        except Exception:
            return "kem decapsulation failed"
        if sha_raw(ss) != str(ev.get("secret_hash") or ""):
            return "kem secret mismatch"
        key, base_nonce, exporter_secret = key_schedule(
            mode, info, psk_id.encode("utf-8") if mode == 1 else b"",
            psk, ss)
        try:
            sealed = bytes.fromhex(str(ev.get("ciphertext") or ""))
            aad = bytes.fromhex(str(ev.get("aad") or ""))
        except ValueError:
            return "malformed ciphertext"
        if aead_open(key, seq_nonce(base_nonce, 0), aad, sealed) is None:
            return "aead open failed"
        st["contexts"][cid] = {
            "key_id": key_id, "generation": int(st["generation"]),
            "mode": mode, "info": info.hex(),
            "exporter_context": str(ev.get("exporter_context") or ""),
            "key": key.hex(), "base_nonce": base_nonce.hex(),
            "exporter_secret": exporter_secret.hex(),
            "export_seq": 0, "recv_seq": 1, "exports": [], "seals": [],
        }
        return None

    def _do_export(self, st, ev):
        ctx, why = self._ctx_ok(st, str(ev.get("context_id") or ""))
        if ctx is None:
            return why
        try:
            seq = int(ev["seq"])
            length = int(ev["length"])
        except (KeyError, TypeError, ValueError):
            return "malformed export"
        if length <= 0 or length > 1024:
            return "bad export length"
        if seq != int(ctx["export_seq"]):
            return "exporter sequence mismatch"
        bound = bytes.fromhex(str(ctx["exporter_context"]))
        request_context = bytes.fromhex(str(ev.get("exporter_context") or ""))
        if request_context != bound:
            return "exporter context mismatch"
        value = exporter_value(bytes.fromhex(str(ctx["exporter_secret"])),
                               bound,
                               str(ev.get("label") or "").encode("utf-8"),
                               length)
        if value.hex() != str(ev.get("expected") or ""):
            return "exporter value mismatch"
        ctx["export_seq"] = seq + 1
        ctx["exports"].append({"seq": seq, "label": str(ev.get("label") or ""),
                               "length": length,
                               "value_digest": sha_raw(value)})
        return None

    def _do_seal(self, st, ev):
        ctx, why = self._ctx_ok(st, str(ev.get("context_id") or ""))
        if ctx is None:
            return why
        try:
            seq = int(ev["seq"])
        except (KeyError, TypeError, ValueError):
            return "malformed seal"
        if seq != int(ctx["recv_seq"]):
            return "nonce sequence mismatch"
        try:
            sealed = bytes.fromhex(str(ev.get("ciphertext") or ""))
            aad = bytes.fromhex(str(ev.get("aad") or ""))
        except ValueError:
            return "malformed ciphertext"
        nonce = seq_nonce(bytes.fromhex(str(ctx["base_nonce"])), seq)
        plaintext = aead_open(bytes.fromhex(str(ctx["key"])), nonce, aad,
                              sealed)
        if plaintext is None:
            return "aead open failed"
        ctx["recv_seq"] = seq + 1
        ctx["seals"].append({"seq": seq, "plaintext_digest": sha_raw(plaintext)})
        return None

    def _do_rotate(self, st, ev):
        try:
            generation = int(ev["generation"])
        except (KeyError, TypeError, ValueError):
            return "malformed rotation"
        key_name = str(ev.get("key") or "")
        if key_name not in st["keys"]:
            return "unknown rotation key"
        if str(ev.get("key_id") or "") != str(st["keys"][key_name]):
            return "rotation key id mismatch"
        if generation <= int(st["generation"]):
            return "rotation rollback"
        st["generation"] = generation
        st["current_key"] = key_name
        return None

    def apply(self, event):
        handlers = {"open": self._do_open, "export": self._do_export,
                    "seal": self._do_seal, "rotate": self._do_rotate}
        handler = handlers.get(event.get("type"))
        if handler is None:
            self.st["rejected"].append({"why": "unknown event"})
            return
        work = copy.deepcopy(self.st)
        why = handler(work, event)
        if why is not None:
            self.st["rejected"].append({"why": str(why)})
            return
        work["applied"] += 1
        self.st = work

    def run(self, events):
        for event in events:
            if event.get("type") == "crash":
                continue
            self.apply(event)
        return self.st


def norm(st):
    contexts = {}
    for cid, ctx in st.get("contexts", {}).items():
        contexts[str(cid)] = {
            "key_id": str(ctx["key_id"]),
            "generation": int(ctx["generation"]),
            "mode": int(ctx["mode"]),
            "info": str(ctx["info"]),
            "exporter_context": str(ctx["exporter_context"]),
            "export_seq": int(ctx["export_seq"]),
            "recv_seq": int(ctx["recv_seq"]),
            "exports": [{"seq": int(e["seq"]), "label": str(e["label"]),
                         "length": int(e["length"]),
                         "value_digest": str(e["value_digest"])}
                        for e in ctx.get("exports", [])],
            "seals": [{"seq": int(s["seq"]),
                       "plaintext_digest": str(s["plaintext_digest"])}
                      for s in ctx.get("seals", [])],
        }
    return {
        "recipient": str(st["recipient"]),
        "sender": str(st["sender"]),
        "mode": int(st["mode"]),
        "info": str(st["info"]),
        "psk_id": str(st["psk_id"]),
        "generation": int(st["generation"]),
        "current_key": str(st["current_key"]),
        "keys": {str(k): str(v) for k, v in st.get("keys", {}).items()},
        "contexts": contexts,
        "rejected_count": len(st.get("rejected", [])),
        "applied": int(st.get("applied", 0)),
    }


def _load_axis(work: Path):
    world = load_json(work / "factory" / "world.json")
    frozen = load_json(work / "factory" / "hpke_keys.json")
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        scenarios[path.stem] = load_events(path)
    return world, frozen, scenarios


def _snapshot_state(art):
    snap = art.get("snapshot")
    return snap.get("state") if isinstance(snap, dict) else None


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, frozen, scenarios = _load_axis(work)
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(Sim(world, frozen).run(events))
        if art is None:
            continue
        state = _snapshot_state(art)
        if state is None:
            continue
        try:
            got = norm(state)
        except (KeyError, TypeError, ValueError) as exc:
            continue
        ok = got == expected
        detail[name] = {'ok': ok, 'expected_rejected': expected['rejected_count'], 'got_rejected': got['rejected_count']}
    return detail

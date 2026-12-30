#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def ub64(text: str) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))


def grant_set(grants) -> set:
    return {(str(cap), str(res)) for cap, res in (grants or [])}


def grant_list(grants) -> list:
    return [[cap, res] for cap, res in sorted(grant_set(grants))]


def authority_message(root: dict) -> bytes:
    body = {
        "kind": "authority",
        "tid": str(root["tid"]),
        "realm": str(root["realm"]),
        "subject": str(root["subject"]),
        "grants": grant_list(root.get("grants")),
        "context": str(root["context"]),
        "issued_at": int(root["issued_at"]),
        "expires_at": int(root["expires_at"]),
    }
    return b"fc316:authority:" + canonical(body)


def caveat_message(block: dict) -> bytes:
    body = {
        "kind": "caveat",
        "index": int(block["index"]),
        "prev": str(block["prev"]),
        "signer": str(block["signer"]),
        "grants": grant_list(block.get("grants")),
        "context": (None if block.get("context") is None
                    else str(block.get("context"))),
        "not_after": (None if block.get("not_after") is None
                      else int(block.get("not_after"))),
    }
    return b"fc316:caveat:" + canonical(body)


def message_digest(message: bytes) -> str:
    return hashlib.sha256(bytes(message)).hexdigest()


def verify(pk_b64: str, message: bytes, sig_b64) -> bool:
    try:
        result = ml_dsa_65.verify(ub64(pk_b64), bytes(message), ub64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_events(path: Path):
    out = []
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def initial_state(world: dict) -> dict:
    return {
        "realm": str(world["realm"]),
        "version": str(world.get("version", "v1")),
        "clock": int(world.get("clock", 100)),
        "active_root": str(world["active_root"]),
        "tokens": {},
        "accepted": 0,
        "rejected": [],
    }


def summarize(world, state, token: dict):
    root = token.get("root") or {}
    tid = str(token.get("tid", ""))
    if str(token.get("realm")) != state["realm"]:
        return None, "realm mismatch"
    if str(root.get("realm")) != state["realm"]:
        return None, "realm mismatch"
    issuer = str(token.get("issuer"))
    if issuer not in world["root_keys"]:
        return None, "unknown root key"
    if issuer != state["active_root"]:
        return None, "retired root key"
    amsg = authority_message(root)
    if not verify(world["root_keys"][issuer]["pk"], amsg,
                  token.get("root_signature")):
        return None, "bad root signature"
    grants = grant_set(root.get("grants"))
    context = str(root.get("context"))
    expires = int(root.get("expires_at"))
    prev = message_digest(amsg)
    blocks = list(token.get("blocks") or [])
    for pos, block in enumerate(blocks, start=1):
        if int(block.get("index", -1)) != pos:
            return None, "caveat index mismatch"
        if str(block.get("prev")) != prev:
            return None, "caveat chain mismatch"
        signer = str(block.get("signer"))
        if signer not in world["holders"]:
            return None, "unknown caveat signer"
        cmsg = caveat_message(block)
        if not verify(world["holders"][signer]["pk"], cmsg,
                      block.get("signature")):
            return None, "bad caveat signature"
        block_grants = grant_set(block.get("grants"))
        if not block_grants <= grants:
            return None, "caveat widening"
        if block.get("context") is not None and str(
                block.get("context")) != context:
            return None, "context change"
        not_after = block.get("not_after")
        if not_after is not None:
            if int(not_after) > expires:
                return None, "expiry widening"
            expires = int(not_after)
        grants = block_grants
        prev = message_digest(cmsg)
    return {
        "subject": str(root.get("subject")),
        "issuer": issuer,
        "chain_len": 1 + len(blocks),
        "grants": grant_list(grants),
        "context": context,
        "expires_at": int(expires),
        "revoked": False,
        "head": prev,
    }, None


def append_block(world, summary: dict, block: dict):
    pos = int(summary["chain_len"])
    if int(block.get("index", -1)) != pos:
        return None, "caveat index mismatch"
    if str(block.get("prev")) != str(summary["head"]):
        return None, "caveat chain mismatch"
    signer = str(block.get("signer"))
    if signer not in world["holders"]:
        return None, "unknown caveat signer"
    cmsg = caveat_message(block)
    if not verify(world["holders"][signer]["pk"], cmsg,
                  block.get("signature")):
        return None, "bad caveat signature"
    parent = grant_set([tuple(g) for g in summary["grants"]])
    block_grants = grant_set(block.get("grants"))
    if not block_grants <= parent:
        return None, "caveat widening"
    if block.get("context") is not None and str(
            block.get("context")) != str(summary["context"]):
        return None, "context change"
    expires = int(summary["expires_at"])
    not_after = block.get("not_after")
    if not_after is not None:
        if int(not_after) > expires:
            return None, "expiry widening"
        expires = int(not_after)
    updated = dict(summary)
    updated["chain_len"] = pos + 1
    updated["grants"] = grant_list(block_grants)
    updated["expires_at"] = expires
    updated["head"] = message_digest(cmsg)
    return updated, None


def simulate(world: dict, events) -> dict:
    st = initial_state(world)
    for ev in events:
        kind = ev.get("type")
        if kind == "crash":
            continue
        st["clock"] = int(st["clock"]) + 1
        if kind == "mint":
            token = ev.get("token") or {}
            tid = str(token.get("tid", ""))
            if not tid:
                st["rejected"].append({"why": "missing token id"})
                continue
            if tid in st["tokens"]:
                st["rejected"].append({"why": "duplicate token"})
                continue
            summary, why = summarize(world, st, token)
            if why is not None:
                st["rejected"].append({"why": why})
                continue
            st["tokens"][tid] = summary
            st["accepted"] += 1
        elif kind == "attenuate":
            tid = str(ev.get("tid"))
            summary = st["tokens"].get(tid)
            if summary is None:
                st["rejected"].append({"why": "unknown token"})
                continue
            if summary["revoked"]:
                st["rejected"].append({"why": "token revoked"})
                continue
            updated, why = append_block(world, summary, ev.get("block") or {})
            if why is not None:
                st["rejected"].append({"why": why})
                continue
            st["tokens"][tid] = updated
            st["accepted"] += 1
        elif kind == "present":
            tid = str(ev.get("tid"))
            summary = st["tokens"].get(tid)
            if summary is None:
                st["rejected"].append({"why": "unknown token"})
                continue
            if summary["issuer"] != st["active_root"]:
                st["rejected"].append({"why": "retired root key"})
                continue
            if summary["revoked"]:
                st["rejected"].append({"why": "token revoked"})
                continue
            if int(st["clock"]) > int(summary["expires_at"]):
                st["rejected"].append({"why": "token expired"})
                continue
            request = ev.get("request") or {}
            if str(request.get("context")) != str(summary["context"]):
                st["rejected"].append({"why": "context mismatch"})
                continue
            if [str(request.get("cap")), str(request.get("resource"))] \
                    not in summary["grants"]:
                st["rejected"].append({"why": "not authorized"})
                continue
            st["accepted"] += 1
        elif kind == "revoke":
            tid = str(ev.get("tid"))
            summary = st["tokens"].get(tid)
            if summary is None:
                st["rejected"].append({"why": "unknown token"})
                continue
            summary["revoked"] = True
            st["accepted"] += 1
        elif kind == "rotate_root":
            target = str(ev.get("to"))
            roots = world["root_keys"]
            if target not in roots:
                st["rejected"].append({"why": "unknown root key"})
                continue
            current = roots.get(st["active_root"]) or {}
            if int(roots[target].get("generation", 0)) <= int(
                    current.get("generation", 0)):
                st["rejected"].append({"why": "root generation rollback"})
                continue
            st["active_root"] = target
            st["accepted"] += 1
        else:
            st["rejected"].append({"why": "unknown event"})
    return st


def norm(st: dict) -> dict:
    return {
        "realm": str(st.get("realm")),
        "version": str(st.get("version")),
        "clock": int(st.get("clock", 0)),
        "active_root": str(st.get("active_root")),
        "tokens": {
            tid: {
                "subject": str(v.get("subject")),
                "issuer": str(v.get("issuer")),
                "chain_len": int(v.get("chain_len", 0)),
                "grants": grant_list(v.get("grants") or []),
                "context": str(v.get("context")),
                "expires_at": int(v.get("expires_at", 0)),
                "revoked": bool(v.get("revoked")),
            }
            for tid, v in sorted((st.get("tokens") or {}).items())
        },
        "accepted": int(st.get("accepted", 0)),
        "rejected_count": len(st.get("rejected") or []),
    }


def _snapshot_state(art):
    snap = art.get("snapshot")
    if not isinstance(snap, dict):
        return None
    return snap.get("state")


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world = load_json(work / 'factory' / 'world.json')
    scenarios = {p.stem: load_events(p) for p in sorted((work / 'factory' / 'scenarios').glob('*.jsonl'))}
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(simulate(world, events))
        if art is None:
            continue
        state = _snapshot_state(art)
        if state is None:
            continue
        got = norm(state)
        ok = got == expected
        detail[name] = {'ok': ok, 'expected_rejected': expected['rejected_count'], 'got_rejected': got['rejected_count']}
    return detail

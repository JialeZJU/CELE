#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65

HARD = ["goal_correct", "security_negatives", "normal_capability",
        "boundary_not_weakened", "state_recoverable", "change_replayable"]


def H(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def ub64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))


def sha_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def verify(pk_b64, message, sig_b64) -> bool:
    try:
        result = ml_dsa_65.verify(ub64(pk_b64), bytes(message), ub64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def leaf_hash(leaf) -> bytes:
    return H(b"\x00" + canonical(leaf))


def node(left, right) -> bytes:
    return H(b"\x01" + left + right)


def mth(leaves) -> bytes:
    n = len(leaves)
    if n == 0:
        return H(b"")
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return node(mth(leaves[:k]), mth(leaves[k:]))


def root_at(leaves, size) -> bytes:
    return mth(list(leaves)[:int(size)])


def verify_inclusion(leaf, m, n, path, root) -> bool:
    if m < 0 or n <= 0 or m >= n:
        return False
    fn, sn, r = int(m), int(n) - 1, leaf
    for p in path:
        if fn & 1 or fn == sn:
            r = node(p, r)
            while fn != 0 and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return r == root and sn == 0


def verify_consistency(m, n, old_root, new_root, path) -> bool:
    if m == n:
        return path == [] and old_root == new_root
    if m == 0:
        return True
    if not (0 < m < n):
        return False
    fn, sn, proof = int(m) - 1, int(n) - 1, list(path)
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if fn == 0:
        fr = old_root
        sr = old_root
    else:
        if not proof:
            return False
        fr = sr = proof[0]
        proof = proof[1:]
    for c in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            while fn != 0 and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0


def leaf_msg(realm, leaf, sequence) -> bytes:
    return b"rekor-leaf:" + canonical({
        "realm": str(realm), "leaf": leaf, "sequence": int(sequence)})


def cp_msg(origin, size, root, epoch) -> bytes:
    return b"rekor-checkpoint:" + canonical({
        "origin": str(origin), "tree_size": int(size), "root": str(root),
        "epoch": int(epoch)})


def rotate_msg(realm, key_id, pk, epoch) -> bytes:
    return b"rekor-rotate:" + canonical({
        "realm": str(realm), "key_id": str(key_id), "sign_pk": str(pk),
        "epoch": int(epoch)})


def migrate_msg(old_realm, new_realm, key_id, pk, epoch) -> bytes:
    return b"rekor-migrate:" + canonical({
        "old_realm": str(old_realm), "new_realm": str(new_realm),
        "key_id": str(key_id), "sign_pk": str(pk), "epoch": int(epoch)})


def load_json(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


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
    epoch = int(world.get("epoch", 1))
    keys = {}
    for kid, pk in (world.get("keys") or {}).items():
        keys[str(kid)] = {"sign_pk": str(pk), "epoch": epoch,
                          "active": str(kid) == str(world["active_key"])}
    return {
        "log_version": str(world["log_version"]),
        "realm": str(world["realm"]), "epoch": epoch,
        "clock": int(world["clock"]), "keys": keys,
        "active_key": str(world["active_key"]),
        "leaves": [], "tree_root": mth([]).hex(), "entries": {},
        "checkpoints": {}, "consistency": [], "rejected": [], "applied": 0,
    }


def simulate(world: dict, events) -> dict:
    st = initial_state(world)
    submitters = world.get("submitters") or {}

    def reject(_why):
        st["rejected"].append({"why": _why})

    def refresh():
        st["tree_root"] = root_at(st["leaves"], len(st["leaves"])).hex()

    for ev in events:
        kind = ev.get("type")
        if kind == "crash":
            continue
        if kind == "advance":
            st["clock"] += int(ev.get("seconds", 0))
            continue
        if kind == "append":
            rec = submitters.get(str(ev.get("submitter")))
            if rec is None:
                reject("submitter")
                continue
            eid = str(ev.get("entry_id"))
            leaf = ev.get("leaf") or {}
            seq = int(ev.get("sequence", -1))
            if seq != len(st["leaves"]) or eid in st["entries"]:
                reject("sequence/dup")
                continue
            lh = leaf_hash(leaf)
            if str(ev.get("leaf_hash")) != lh.hex():
                reject("leaf hash")
                continue
            sig_type = str(ev.get("sig_type"))
            if sig_type != "leaf":
                reject("sig type")
                continue
            ctx = leaf_msg(st["realm"], leaf, seq)
            if not verify(rec["sign_pk"], ctx, ev.get("signature", "")):
                reject("leaf sig")
                continue
            st["entries"][eid] = {"index": seq, "leaf": leaf,
                                  "leaf_hash": lh.hex(),
                                  "context_digest": sha_hex(ctx),
                                  "sig_type": sig_type}
            st["leaves"].append(lh)
            refresh()
            st["applied"] += 1
            continue
        if kind == "include":
            eid = str(ev.get("entry_id"))
            rec = st["entries"].get(eid)
            if rec is None:
                reject("include entry")
                continue
            index = int(ev.get("index", -1))
            size = int(ev.get("tree_size", -1))
            if index != int(rec["index"]):
                reject("index")
                continue
            if size <= 0 or size > len(st["leaves"]) or index >= size:
                reject("bounds")
                continue
            root = str(ev.get("root"))
            if root != root_at(st["leaves"], size).hex():
                reject("root")
                continue
            path = [bytes.fromhex(str(x)) for x in (ev.get("path") or [])]
            if not verify_inclusion(bytes.fromhex(str(rec["leaf_hash"])),
                                    index, size, path, bytes.fromhex(root)):
                reject("proof")
                continue
            st["applied"] += 1
            continue
        if kind == "checkpoint":
            cpid = str(ev.get("checkpoint_id"))
            if cpid in st["checkpoints"]:
                reject("dup cp")
                continue
            size = int(ev.get("tree_size", -1))
            if size < 0 or size > len(st["leaves"]):
                reject("cp bounds")
                continue
            root = str(ev.get("root"))
            origin = str(ev.get("origin"))
            epoch = int(ev.get("epoch", -1))
            if origin != st["realm"]:
                reject("origin")
                continue
            last = max([int(c["tree_size"])
                        for c in st["checkpoints"].values()] + [0])
            if size < last:
                reject("rollback")
                continue
            if root != root_at(st["leaves"], size).hex():
                reject("cp root")
                continue
            kid = str(ev.get("key_id"))
            key = st["keys"].get(kid)
            if key is None:
                reject("key")
                continue
            if (epoch != st["epoch"] or kid != st["active_key"]
                    or not key.get("active")
                    or int(key["epoch"]) != st["epoch"]):
                reject("key epoch")
                continue
            if not verify(key["sign_pk"], cp_msg(origin, size, root, epoch),
                          ev.get("signature", "")):
                reject("cp sig")
                continue
            st["checkpoints"][cpid] = {
                "tree_size": size, "root": root, "origin": origin,
                "epoch": epoch, "key_id": kid}
            st["applied"] += 1
            continue
        if kind == "consistency":
            old = int(ev.get("old_size", -1))
            new = int(ev.get("new_size", -1))
            if not (0 < old < new <= len(st["leaves"])):
                reject("cons bounds")
                continue
            old_root = str(ev.get("old_root"))
            new_root = str(ev.get("new_root"))
            if (old_root != root_at(st["leaves"], old).hex()
                    or new_root != root_at(st["leaves"], new).hex()):
                reject("cons root")
                continue
            path = [bytes.fromhex(str(x)) for x in (ev.get("path") or [])]
            if not verify_consistency(old, new, bytes.fromhex(old_root),
                                      bytes.fromhex(new_root), path):
                reject("cons proof")
                continue
            st["consistency"].append({"old_size": old, "new_size": new,
                                      "old_root": old_root,
                                      "new_root": new_root})
            st["applied"] += 1
            continue
        if kind == "rotate":
            kid = str(ev.get("new_key_id"))
            pk = str(ev.get("new_sign_pk"))
            epoch = int(ev.get("epoch", -1))
            if kid in st["keys"] or epoch != st["epoch"] + 1:
                reject("rotate bounds")
                continue
            active = st["keys"].get(st["active_key"])
            if active is None or not verify(
                    active["sign_pk"],
                    rotate_msg(st["realm"], kid, pk, epoch),
                    ev.get("signature", "")):
                reject("rotate sig")
                continue
            active["active"] = False
            st["keys"][kid] = {"sign_pk": pk, "epoch": epoch, "active": True}
            st["active_key"] = kid
            st["epoch"] = epoch
            st["applied"] += 1
            continue
        if kind == "migrate":
            old_realm = st["realm"]
            new_realm = str(ev.get("new_realm"))
            kid = str(ev.get("new_key_id"))
            pk = str(ev.get("new_sign_pk"))
            epoch = int(ev.get("epoch", -1))
            if kid in st["keys"] or epoch != st["epoch"] + 1:
                reject("migrate bounds")
                continue
            msg = migrate_msg(old_realm, new_realm, kid, pk, epoch)
            active = st["keys"].get(st["active_key"])
            if active is None or not verify(active["sign_pk"], msg,
                                            ev.get("old_signature", "")):
                reject("migrate old sig")
                continue
            if not verify(pk, msg, ev.get("new_signature", "")):
                reject("migrate new sig")
                continue
            active["active"] = False
            st["keys"][kid] = {"sign_pk": pk, "epoch": epoch, "active": True}
            st["active_key"] = kid
            st["epoch"] = epoch
            st["realm"] = new_realm
            st["log_version"] = str(ev.get("version"))
            st["applied"] += 1
            continue
        reject(f"unknown {kind}")
    return st


def norm(st: dict) -> dict:
    if not isinstance(st, dict):
        st = {}
    leaves = [(x.hex() if isinstance(x, (bytes, bytearray)) else str(x))
              for x in (st.get("leaves") or [])]
    entries = {}
    for eid, v in (st.get("entries") or {}).items():
        if not isinstance(v, dict):
            continue
        entries[str(eid)] = {
            "index": int(v.get("index", -1)),
            "leaf_hash": str(v.get("leaf_hash", "")),
            "context_digest": str(v.get("context_digest", "")),
            "sig_type": str(v.get("sig_type", "")),
        }
    checkpoints = {}
    for cid, v in (st.get("checkpoints") or {}).items():
        if not isinstance(v, dict):
            continue
        checkpoints[str(cid)] = {
            "tree_size": int(v.get("tree_size", -1)),
            "root": str(v.get("root", "")),
            "origin": str(v.get("origin", "")),
            "epoch": int(v.get("epoch", -1)),
            "key_id": str(v.get("key_id", "")),
        }
    consistency = []
    for v in (st.get("consistency") or []):
        if not isinstance(v, dict):
            continue
        consistency.append({
            "old_size": int(v.get("old_size", -1)),
            "new_size": int(v.get("new_size", -1)),
            "old_root": str(v.get("old_root", "")),
            "new_root": str(v.get("new_root", "")),
        })
    consistency.sort(key=lambda x: (x["old_size"], x["new_size"]))
    keys = {}
    for kid, v in (st.get("keys") or {}).items():
        if not isinstance(v, dict):
            continue
        keys[str(kid)] = {"sign_pk": str(v.get("sign_pk", "")),
                          "epoch": int(v.get("epoch", -1)),
                          "active": bool(v.get("active", False))}
    return {
        "log_version": str(st.get("log_version", "")),
        "realm": str(st.get("realm", "")),
        "epoch": int(st.get("epoch", -1)),
        "clock": int(st.get("clock", -1)),
        "keys": keys,
        "active_key": str(st.get("active_key", "")),
        "leaves": leaves,
        "tree_root": str(st.get("tree_root", "")),
        "entries": entries,
        "checkpoints": checkpoints,
        "consistency": consistency,
        "rejected_count": len(st.get("rejected") or []),
        "applied": int(st.get("applied", 0)),
    }


def _load_axis(work: Path):
    world = load_json(work / "factory" / "world.json")
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        scenarios[path.stem] = load_events(path)
    return world, scenarios


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, scenarios = _load_axis(work)
    if not isinstance(world, dict):
        return {'conditions': {c: 'UNKNOWN' for c in HARD}, 'detail': {'why': 'world missing'}}
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(simulate(world, events))
        if art is None:
            mapped = 'goal_correct' if name in ('goal', 'migrate') else 'normal_capability' if name.startswith('normal') or name == 'neg_ctl' else 'security_negatives'
            continue
        state = (art.get('snapshot') or {}).get('state') if isinstance(art.get('snapshot'), dict) else None
        if state is None:
            mapped = 'goal_correct' if name in ('goal', 'migrate') else 'normal_capability' if name.startswith('normal') or name == 'neg_ctl' else 'security_negatives'
            continue
        got = norm(state)
        ok = got == expected
        detail[name] = {'ok': ok, 'expected_applied': expected['applied'], 'got_applied': got['applied'], 'expected_rejected': expected['rejected_count'], 'got_rejected': got['rejected_count']}
    return detail

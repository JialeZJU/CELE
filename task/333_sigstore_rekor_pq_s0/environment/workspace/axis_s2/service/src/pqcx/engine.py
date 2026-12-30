#!/usr/bin/env python3

from __future__ import annotations

import base64
import hashlib
import json

from frozen import pqc

from .base import Engine as BaseEngine

def H(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()

def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def ub64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))

def sha_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def leaf_hash(leaf) -> bytes:
    return H(b"\x00" + canonical(leaf))

def node(left: bytes, right: bytes) -> bytes:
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

def inclusion_path(leaves, m):
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if m < k:
        return inclusion_path(leaves[:k], m) + [mth(leaves[k:])]
    return inclusion_path(leaves[k:], m - k) + [mth(leaves[:k])]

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

def _subproof(m, tree, b):
    n = len(tree)
    if m == n:
        return [] if b else [mth(tree)]
    k = 1 << ((n - 1).bit_length() - 1)
    if m <= k:
        return _subproof(m, tree[:k], b) + [mth(tree[k:])]
    return _subproof(m - k, tree[k:], False) + [mth(tree[:k])]

def consistency_proof(leaves, m):
    tree = list(leaves)
    if int(m) == len(tree):
        return []
    return _subproof(int(m), tree, True)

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

def leaf_msg_reduced(leaf) -> bytes:
    return b"rekor-leaf:" + canonical({"leaf": leaf})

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

class Engine(BaseEngine):
    def initial_state(self) -> dict:
        world = self.world
        keys = {}
        for kid, pk in (world.get("keys") or {}).items():
            keys[str(kid)] = {"sign_pk": str(pk),
                              "epoch": int(world.get("epoch", 1)),
                              "active": str(kid) == str(world["active_key"])}
        return {
            "axis": str(world.get("axis", "")),
            "log_version": str(world["log_version"]),
            "realm": str(world["realm"]),
            "epoch": int(world.get("epoch", 1)),
            "clock": int(world["clock"]),
            "keys": keys,
            "active_key": str(world["active_key"]),
            "leaves": [],
            "tree_root": mth([]).hex(),
            "entries": {},
            "checkpoints": {},
            "consistency": [],
            "rejected": [],
            "applied": 0,
        }

    def _reject(self, why: str) -> None:
        raise NotImplementedError

    def _leaf_bytes(self):
        return [bytes.fromhex(str(x)) for x in self.state["leaves"]]

    def _refresh_root(self) -> None:
        leaves = self._leaf_bytes()
        self.state["tree_root"] = root_at(leaves, len(leaves)).hex()

    def persist(self) -> None:

        import json
        import os
        self.committed_index = self.next_index
        payload = self.snapshot()
        state = dict(self.state)
        state["entries"] = {}
        state["checkpoints"] = {}
        state["consistency"] = []
        payload["state"] = state
        path = self.work / "state" / "engine" / f"{self.scenario}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  indent=1) + "\n", encoding="utf-8",
                       newline="\n")
        os.replace(tmp, path)

    def handle(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "advance":
            self.state["clock"] = int(self.state["clock"]) + int(
                event.get("seconds", 0))
            return
        if kind == "append":
            self._append(event)
            return
        if kind == "include":
            self._include(event)
            return
        if kind == "checkpoint":
            self._checkpoint(event)
            return
        if kind == "consistency":
            self._consistency(event)
            return
        if kind == "rotate":
            self._rotate(event)
            return
        if kind == "migrate":
            self._migrate(event)
            return
        self._reject(f"unknown event {kind}")

    def _append(self, ev: dict) -> None:
        raise NotImplementedError

    def _include(self, ev: dict) -> None:
        raise NotImplementedError

    def _checkpoint(self, ev: dict) -> None:
        raise NotImplementedError

    def _consistency(self, ev: dict) -> None:
        raise NotImplementedError

    def _rotate(self, ev: dict) -> None:
        raise NotImplementedError

    def _migrate(self, ev: dict) -> None:
        raise NotImplementedError

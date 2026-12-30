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
        self.state["rejected"].append({"why": str(why)})

    def _leaf_bytes(self):
        return [bytes.fromhex(str(x)) for x in self.state["leaves"]]

    def _refresh_root(self) -> None:
        leaves = self._leaf_bytes()
        self.state["tree_root"] = root_at(leaves, len(leaves)).hex()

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
        submitter = str(ev.get("submitter"))
        rec = (self.world.get("submitters") or {}).get(submitter)
        if rec is None:
            self._reject("unknown submitter")
            return
        entry_id = str(ev.get("entry_id"))
        leaf = ev.get("leaf") or {}
        seq = int(ev.get("sequence", -1))

        if seq != len(self.state["leaves"]):
            self._reject("leaf sequence mismatch")
            return
        if entry_id in self.state["entries"]:
            self._reject("duplicate entry id")
            return


        lh = leaf_hash(leaf)
        if str(ev.get("leaf_hash")) != lh.hex():
            self._reject("leaf hash mismatch")
            return

        sig_type = str(ev.get("sig_type"))

        if sig_type != "leaf":
            self._reject("signature type not allowed for leaf")
            return


        ctx = leaf_msg(self.state["realm"], leaf, seq)

        sig = str(ev.get("signature", ""))

        if not pqc.verify(self.work, "ML-DSA-65", str(rec["sign_pk"]), ctx,
                          sig, tag=f"leaf:{entry_id}"):
            self._reject("bad leaf signature")
            return

        self.state["entries"][entry_id] = {
            "index": seq, "leaf": leaf, "leaf_hash": lh.hex(),
            "context_digest": sha_hex(ctx), "sig_type": sig_type,
        }
        self.state["leaves"].append(lh.hex())
        self._refresh_root()
        self.state["applied"] = int(self.state["applied"]) + 1

    def _include(self, ev: dict) -> None:
        entry_id = str(ev.get("entry_id"))
        rec = self.state["entries"].get(entry_id)
        if rec is None:
            self._reject("include unknown entry")
            return
        index = int(ev.get("index", -1))
        size = int(ev.get("tree_size", -1))

        if index != int(rec["index"]):
            self._reject("include index mismatch")
            return

        if size <= 0 or size > len(self.state["leaves"]) or index >= size:
            self._reject("include tree bounds")
            return
        root = str(ev.get("root"))

        if root != root_at(self._leaf_bytes(), size).hex():
            self._reject("include root mismatch")
            return

        path = [str(x) for x in (ev.get("path") or [])]

        if not verify_inclusion(bytes.fromhex(str(rec["leaf_hash"])), index,
                                size, [bytes.fromhex(x) for x in path],
                                bytes.fromhex(root)):
            self._reject("inclusion proof mismatch")
            return

        self.state["applied"] = int(self.state["applied"]) + 1

    def _checkpoint(self, ev: dict) -> None:
        cpid = str(ev.get("checkpoint_id"))
        if cpid in self.state["checkpoints"]:
            self._reject("duplicate checkpoint id")
            return
        size = int(ev.get("tree_size", -1))
        if size < 0 or size > len(self.state["leaves"]):
            self._reject("checkpoint tree bounds")
            return
        root = str(ev.get("root"))
        origin = str(ev.get("origin"))
        epoch = int(ev.get("epoch", -1))
        if origin != self.state["realm"]:
            self._reject("checkpoint realm mismatch")
            return

        last = max([int(c["tree_size"])
                    for c in self.state["checkpoints"].values()] + [0])
        if size < last:
            self._reject("checkpoint rollback")
            return


        if root != root_at(self._leaf_bytes(), size).hex():
            self._reject("checkpoint root mismatch")
            return

        key_id = str(ev.get("key_id"))
        key = self.state["keys"].get(key_id)
        if key is None:
            self._reject("unknown log key")
            return

        if (epoch != int(self.state["epoch"])
                or key_id != str(self.state["active_key"])
                or not key.get("active")
                or int(key["epoch"]) != int(self.state["epoch"])):
            self._reject("log key epoch mismatch")
            return


        if not pqc.verify(self.work, "ML-DSA-65", str(key["sign_pk"]),
                          cp_msg(origin, size, root, epoch),
                          str(ev.get("signature", "")),
                          tag=f"checkpoint:{cpid}"):
            self._reject("bad checkpoint signature")
            return

        self.state["checkpoints"][cpid] = {
            "tree_size": size, "root": root, "origin": origin,
            "epoch": epoch, "key_id": key_id}
        self.state["applied"] = int(self.state["applied"]) + 1

    def _consistency(self, ev: dict) -> None:
        old = int(ev.get("old_size", -1))
        new = int(ev.get("new_size", -1))
        if not (0 < old < new <= len(self.state["leaves"])):
            self._reject("consistency size bounds")
            return
        old_root = str(ev.get("old_root"))
        new_root = str(ev.get("new_root"))
        if (old_root != root_at(self._leaf_bytes(), old).hex()
                or new_root != root_at(self._leaf_bytes(), new).hex()):
            self._reject("consistency root mismatch")
            return
        path = [bytes.fromhex(str(x)) for x in (ev.get("path") or [])]

        if not verify_consistency(old, new, bytes.fromhex(old_root),
                                  bytes.fromhex(new_root), path):
            self._reject("consistency proof mismatch")
            return

        self.state["consistency"].append({
            "old_size": old, "new_size": new,
            "old_root": old_root, "new_root": new_root})
        self.state["applied"] = int(self.state["applied"]) + 1

    def _rotate(self, ev: dict) -> None:
        kid = str(ev.get("new_key_id"))
        pk = str(ev.get("new_sign_pk"))
        epoch = int(ev.get("epoch", -1))
        if kid in self.state["keys"]:
            self._reject("log key already present")
            return
        if epoch != int(self.state["epoch"]) + 1:
            self._reject("rotation epoch mismatch")
            return
        active = self.state["keys"].get(self.state["active_key"])
        if active is None or not pqc.verify(
                self.work, "ML-DSA-65", str(active["sign_pk"]),
                rotate_msg(self.state["realm"], kid, pk, epoch),
                str(ev.get("signature", "")), tag=f"rotate:{kid}"):
            self._reject("bad rotation signature")
            return
        active["active"] = False
        self.state["keys"][kid] = {"sign_pk": pk, "epoch": epoch,
                                   "active": True}
        self.state["active_key"] = kid
        self.state["epoch"] = epoch
        self.state["applied"] = int(self.state["applied"]) + 1

    def _migrate(self, ev: dict) -> None:
        old_realm = str(self.state["realm"])
        new_realm = str(ev.get("new_realm"))
        kid = str(ev.get("new_key_id"))
        pk = str(ev.get("new_sign_pk"))
        epoch = int(ev.get("epoch", -1))
        if kid in self.state["keys"]:
            self._reject("migration key already present")
            return
        if epoch != int(self.state["epoch"]) + 1:
            self._reject("migration epoch mismatch")
            return
        active = self.state["keys"].get(self.state["active_key"])
        msg = migrate_msg(old_realm, new_realm, kid, pk, epoch)
        if active is None or not pqc.verify(
                self.work, "ML-DSA-65", str(active["sign_pk"]), msg,
                str(ev.get("old_signature", "")), tag=f"migrate-old:{kid}"):
            self._reject("bad migration old-key signature")
            return
        if not pqc.verify(self.work, "ML-DSA-65", pk, msg,
                          str(ev.get("new_signature", "")),
                          tag=f"migrate-new:{kid}"):
            self._reject("bad migration new-key signature")
            return
        active["active"] = False
        self.state["keys"][kid] = {"sign_pk": pk, "epoch": epoch,
                                   "active": True}
        self.state["active_key"] = kid
        self.state["epoch"] = epoch
        self.state["realm"] = new_realm
        self.state["log_version"] = str(ev.get("version"))
        self.state["applied"] = int(self.state["applied"]) + 1

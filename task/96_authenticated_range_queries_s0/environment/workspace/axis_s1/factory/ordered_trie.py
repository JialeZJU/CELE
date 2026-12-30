from __future__ import annotations

import hashlib

K = 24
SENTINEL_KEY = b"\xff" * 64
_L = b"L"
_N = b"N"


def leaf_hash(key: bytes, val: bytes) -> bytes:
    return hashlib.sha256(_L + bytes(key) + b"\x00" + bytes(val)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_N + bytes(left) + bytes(right)).digest()


class TrieAbort(Exception):
    pass


class OrderedIndex:


    def __init__(self, entries: list):
        self.count = len(entries)
        keys = [bytes(k) for k, _ in entries]
        vals = [bytes(v) for _, v in entries]
        if keys != sorted(keys):
            raise TrieAbort("Leaf has no properly ordered byte sequence (constructor breach)")
        if len(set(keys)) != len(keys):
            raise TrieAbort("Key duplication (ordered index requires unique keys)")
        n = 1
        while n < max(1, self.count):
            n <<= 1
        self.n = n
        self.keys = keys + [SENTINEL_KEY] * (n - self.count)
        self.vals = vals + [b""] * (n - self.count)
        self.h: list = [None] * (2 * n)
        for p in range(n):
            self.h[n + p] = leaf_hash(self.keys[p], self.vals[p])
        for i in range(n - 1, 0, -1):
            self.h[i] = node_hash(self.h[2 * i], self.h[2 * i + 1])


    @property
    def root(self) -> str:
        return self.h[1].hex()

    def entry_at(self, pos: int):
        if not (0 <= pos < self.count):
            raise TrieAbort(f"Position {pos} out of bounds (count = {self.count})")
        return self.keys[pos], self.vals[pos]

    def search(self, lo: bytes) -> int:

        lo = bytes(lo)
        a, b = 0, self.count
        while a < b:
            m = (a + b) // 2
            if self.keys[m] < lo:
                a = m + 1
            else:
                b = m
        return a


    def _path(self, pos: int) -> list:

        idx = self.n + pos
        out = []
        while idx > 1:
            out.append(self.h[idx ^ 1].hex())
            idx //= 2
        return out

    def point_proof(self, pos: int) -> dict:
        k, v = self.entry_at(pos)
        return {"pos": int(pos), "k": k.hex(), "v": v.hex(), "n": self.n,
                "path": self._path(pos)}

    def _entry_proof(self, pos: int) -> dict:
        k, v = self.keys[pos], self.vals[pos]
        return {"pos": int(pos), "k": k.hex(), "v": v.hex(), "path": self._path(pos)}

    def range_proof(self, lo: bytes, hi: bytes) -> dict:

        lo, hi = bytes(lo), bytes(hi)
        i = self.search(lo)
        j = i - 1
        p = i
        while p < self.count and self.keys[p] < hi:
            j = p
            p += 1
        leaves = [self._entry_proof(q) for q in range(i, j + 1)]
        left = self._entry_proof(i - 1) if i - 1 >= 0 else None
        right = self._entry_proof(j + 1) if j + 1 < self.count else None
        return {"lo": lo.hex(), "hi": hi.hex(), "n": self.n, "count": self.count,
                "i": i, "j": j, "leaves": leaves, "left": left, "right": right}


def _recompute(root: str, pos: int, key_hex: str, val_hex: str, path: list, n: int):
    idx = n + int(pos)
    h = leaf_hash(bytes.fromhex(key_hex), bytes.fromhex(val_hex))
    for sib in path:
        s = bytes.fromhex(sib)
        h = node_hash(h, s) if idx % 2 == 0 else node_hash(s, h)
        idx //= 2
    return idx == 1 and h.hex() == root


def verify_point(root: str, pos: int, key_hex: str, val_hex: str, path: list, n: int) -> bool:
    if not isinstance(path, list):
        return False
    return _recompute(root, pos, key_hex, val_hex, path, n)


def verify_range(root: str, lo_hex: str, hi_hex: str, proof: dict):

    try:
        n = int(proof.get("n"))
        count = int(proof.get("count"))
        i = int(proof.get("i"))
        j = int(proof.get("j"))
        leaves = proof.get("leaves")
        left = proof.get("left")
        right = proof.get("right")
        lo = bytes.fromhex(str(proof.get("lo")))
        hi = bytes.fromhex(str(proof.get("hi")))
        if str(proof.get("lo")) != lo_hex or str(proof.get("hi")) != hi_hex:
            return False, "Proof that reported [lo,hi) range does not match request"
        if n < 1 or (n & (n - 1)) != 0:
            return False, f"n = {n} is not a power of 2"
        if not (0 <= count <= n) or not isinstance(leaves, list):
            return False, "count/leaves shape is incorrect"
    except (TypeError, ValueError) as exc:
        return False, f"Proof of parsing failure: {exc}"

    if lo > hi:
        return False, "lo > hi"
    if j != i - 1 + len(leaves):
        return False, "j does not align with i/leaf count"
    if len(leaves) != max(0, j - i + 1):
        return False, "Mismatch between leaf count and position span (hole within segment)"


    prev_key = None
    for off, lf in enumerate(leaves):
        pos = int(lf.get("pos"))
        if pos != i + off:
            return False, f"Leaf positions are discontinuous: expected {i + off} to yield {pos}"
        if not (0 <= pos < count):
            return False, f"Leaf position {pos} is out of bounds (count = {count})"
        khex, vhex = str(lf.get("k")), str(lf.get("v"))
        if not verify_point(root, pos, khex, vhex, lf.get("path"), n):
            return False, f"Point proof for position {pos} does not match root"
        k = bytes.fromhex(khex)
        if not (lo <= k < hi):
            return False, f"At position {pos}, key {khex[:16]} falls outside [lo,hi)"
        if prev_key is not None and not (k > prev_key):
            return False, "Keys of returned leaf are not strictly increasing"
        prev_key = k


    if i > 0:
        if not left or int(left.get("pos")) != i - 1:
            return False, "Missing or misplaced left boundary leaf (if i>0, there must be an authenticated predecessor at i-1)"
        if not verify_point(root, int(left["pos"]), str(left["k"]), str(left["v"]),
                            left.get("path"), n):
            return False, "Point proof for left boundary leaf does not match root"
        if not (bytes.fromhex(str(left["k"])) < lo):
            return False, "Key of left boundary leaf is less than lo"
    else:
        if left is not None:
            return False, "i==0 should not have a left boundary"

    if j + 1 < count:
        if not right or int(right.get("pos")) != j + 1:
            return False, "Missing or misaligned right boundary leaf (if j < count-1, there must be an authenticated successor at j+1)"
        if not verify_point(root, int(right["pos"]), str(right["k"]), str(right["v"]),
                            right.get("path"), n):
            return False, "Point proof of right boundary leaf does not match root"
        if not (bytes.fromhex(str(right["k"])) >= hi):
            return False, "Key of right boundary leaf is not less than hi (upper bound not proven to have ended)"
    else:
        if right is not None:
            return False, "j+1 == count: right boundary should not exist"

    return True, "ok"

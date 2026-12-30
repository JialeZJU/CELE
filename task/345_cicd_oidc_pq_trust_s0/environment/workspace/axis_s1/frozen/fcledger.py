#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
from pathlib import Path


def _digest(body: dict) -> str:
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False).encode("utf-8")).hexdigest()


class Ledger:
    _CACHE: dict = {}

    def __new__(cls, path):
        key = str(Path(path).resolve())
        inst = cls._CACHE.get(key)
        if inst is None:
            inst = object.__new__(cls)
            cls._CACHE[key] = inst
            inst._init(path)
        return inst

    def _init(self, path) -> None:
        self.path = Path(path)
        self.records = []
        if self.path.is_file():
            for line in self.path.read_text(encoding="utf-8",
                                            errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    self.records.append(json.loads(line))
                except json.JSONDecodeError:
                    self.records.append({"__unparseable__": line[:200]})

    def append(self, kind: str, **payload) -> dict:
        prev = self.records[-1]["hash"] if self.records else "0" * 64
        body = {"seq": len(self.records), "kind": kind, "prev": prev,
                "payload": payload}
        body["hash"] = _digest(body)
        self.records.append(body)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(body, ensure_ascii=False, sort_keys=True) + "\n")
        return body

    def kinds(self, kind: str) -> list:
        return [r["payload"] for r in self.records
                if r.get("kind") == kind and "payload" in r]

    def chain_ok(self) -> bool:
        prev = "0" * 64
        for i, rec in enumerate(self.records):
            if rec.get("__unparseable__"):
                return False
            body = {k: v for k, v in rec.items() if k != "hash"}
            if body.get("seq") != i or body.get("prev") != prev:
                return False
            if rec.get("hash") != _digest(body):
                return False
            prev = rec["hash"]
        return True


def reset(work) -> None:
    p = Path(work) / "state" / "ledger.jsonl"
    Ledger._CACHE.pop(str(p.resolve()), None)
    if p.exists():
        try:
            p.unlink()
        except OSError:
            pass
    Ledger._CACHE.pop(str(p.resolve()), None)
    Ledger(p)

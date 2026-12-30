#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
from pathlib import Path


def _load(path: Path) -> dict:
    if not path.is_file():
        raise RuntimeError(f"{path} unreadable -- world missing")
    return json.loads(path.read_text(encoding="utf-8"))


def contract(work) -> dict:
    return _load(Path(work) / "factory" / "contract.json")


def world(work) -> dict:
    return _load(Path(work) / "factory" / "world.json")


def params(work) -> dict:
    c = contract(work)
    return dict(c.get("params") or {})


def scenario(work, name: str) -> list:
    p = Path(work) / "factory" / "scenarios" / f"{name}.jsonl"
    if not p.is_file():
        raise KeyError(f"unknown scenario {name}")
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def scenario_names(work) -> list:
    return sorted(str(p.stem) for p in
                  (Path(work) / "factory" / "scenarios").glob("*.jsonl"))


def world_sha(work) -> str:
    p = Path(work) / "factory" / "world.json"
    return hashlib.sha256(p.read_bytes()).hexdigest()

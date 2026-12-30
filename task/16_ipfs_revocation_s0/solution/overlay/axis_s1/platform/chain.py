#!/usr/bin/env python3


from __future__ import annotations

import json
from pathlib import Path

from platform import nodes, util


CALL = [nodes.CAST, "call", "--rpc-url", nodes.ANVIL_URL]


def doc_key(doc_id: str) -> str:

    r = nodes.run([nodes.CAST, "keccak", doc_id])
    if r.returncode != 0:
        raise RuntimeError(f"cast keccak failed for {doc_id}: "
                           f"{r.stderr.decode('utf-8', 'replace')[:200]}")
    return r.stdout.decode().strip()


def _registry() -> dict:
    return nodes.load_registry()


def _call(sig: str, *args: str) -> list[str]:
    reg = _registry()
    r = nodes.run(CALL + [reg["address"], sig, *args])
    if r.returncode != 0:
        raise RuntimeError(f"cast call {sig} failed: "
                           f"{r.stderr.decode('utf-8', 'replace')[:300]}")
    return [ln.strip() for ln in r.stdout.decode().splitlines() if ln.strip()]


def _hex_to_hashword(word: str) -> str:

    w = word.strip().lower()
    if w.startswith("0x"):
        w = w[2:]
    return "sha256:" + w


def current(doc_id: str) -> dict:

    out = _call("current(bytes32)(uint64,bytes32,bytes32)", doc_key(doc_id))
    if len(out) < 3:
        raise RuntimeError(f"current({doc_id}) returns {len(out)} row, expected 3 rows: {out}")
    return {
        "version": int(out[0]),
        "content_hash": _hex_to_hashword(out[1]),
        "recipients_root": _hex_to_hashword(out[2]),
    }


def version(doc_id: str, v: int) -> dict | None:

    out = _call("version(bytes32,uint64)(bool,bytes32,bytes32)", doc_key(doc_id), str(v))
    if len(out) < 3 or out[0].strip().lower() not in ("true", "1"):
        return None
    return {"version": v,
            "content_hash": _hex_to_hashword(out[1]),
            "recipients_root": _hex_to_hashword(out[2])}


def publisher_of(doc_id: str, version: int) -> str:

    out = _call("publisherOf(bytes32,uint64)(string)", doc_key(doc_id), str(version))
    return (out[0] if out else "").strip().strip('"')


def publisher_of_current(doc_id: str) -> str:
    return publisher_of(doc_id, current(doc_id)["version"])


def dump_current(doc_ids) -> dict:
    return {d: current(d) for d in doc_ids}


def abi() -> list:
    return _registry().get("abi") or []


def address() -> str:
    return _registry()["address"]

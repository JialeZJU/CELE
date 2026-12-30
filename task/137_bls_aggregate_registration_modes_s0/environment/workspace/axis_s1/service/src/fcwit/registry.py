


from __future__ import annotations

from . import bls
from .common import read_jsonl, write_json


def registry_path(work):
    return work / "state" / "registry.json"


def build_registry(work) -> dict:

    raise NotImplementedError("core implementation placeholder")


def load_registry(work) -> dict:
    from .common import read_json
    return read_json(registry_path(work), default={"entries": []}) or {"entries": []}


def active_by_subject(work) -> dict:
    reg = load_registry(work)
    out = {}
    for e in reg.get("entries", []):
        if e.get("active"):
            out[str(e.get("subject"))] = e
    return out

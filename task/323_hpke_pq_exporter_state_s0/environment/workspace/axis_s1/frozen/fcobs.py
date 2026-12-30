#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

_INSTALLED = False
_ACTIVE = False
_EVENTS: list = []
_EXCLUDE: tuple = ()


def _included(realpath: str) -> bool:
    for pre in _EXCLUDE:
        if realpath == pre or realpath.startswith(pre.rstrip("/") + os.sep):
            return True
    return False


def _hook(event, args):
    if not _ACTIVE or event != "open":
        return
    try:
        raw = args[0]
    except Exception:
        return
    if isinstance(raw, int):
        return
    try:
        p = os.fspath(raw)
    except TypeError:
        return
    if isinstance(p, bytes):
        p = p.decode("utf-8", "replace")
    if not isinstance(p, str) or p.startswith("<"):
        return
    try:
        rp = os.path.realpath(p)
    except Exception:
        rp = p
    if _included(rp):
        return
    _EVENTS.append({"path": p, "realpath": rp})


def install() -> None:
    global _INSTALLED
    if _INSTALLED:
        return
    sys.addaudithook(_hook)
    _INSTALLED = True


def start(exclude_prefixes) -> None:
    global _ACTIVE, _EXCLUDE
    _EVENTS.clear()
    _EXCLUDE = tuple(str(x) for x in exclude_prefixes)
    _ACTIVE = True


def events() -> list:
    return list(_EVENTS)


def stop(logpath) -> list:
    global _ACTIVE
    _ACTIVE = False
    logpath = Path(logpath)
    logpath.parent.mkdir(parents=True, exist_ok=True)
    prev = "0" * 64
    lines = []
    for i, ev in enumerate(_EVENTS):
        body = {"seq": i, "path": ev["path"], "realpath": ev["realpath"],
                "prev": prev}
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")).hexdigest()
        lines.append(json.dumps(body, ensure_ascii=False, sort_keys=True))
        prev = body["hash"]
    with logpath.open("w", encoding="utf-8", newline="\n") as fh:
        for ln in lines:
            fh.write(ln + "\n")
    return list(_EVENTS)


def chain_ok(records) -> bool:
    prev = "0" * 64
    for i, rec in enumerate(records):
        body = {k: v for k, v in rec.items() if k != "hash"}
        if body.get("seq") != i or body.get("prev") != prev:
            return False
        if rec.get("hash") != hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")).hexdigest():
            return False
        prev = rec["hash"]
    return True

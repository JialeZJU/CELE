#!/usr/bin/env python3


from __future__ import annotations

import json
import os
from pathlib import Path


MESSAGE_DST_POP = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
MESSAGE_DST_BASIC = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"

POP_DST = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"


def work_dir() -> Path:
    return Path(os.environ.get("FCWIT_WORK") or os.environ.get("WORKDIR") or "/work/axis_s1")


def b(x: str) -> bytes:
    return bytes.fromhex(x.strip())


def hx(x: bytes) -> str:
    return bytes(x).hex()


def read_json(path, default=None):
    p = Path(path)
    if not p.is_file():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def read_jsonl(path) -> list:
    p = Path(path)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(json.loads(line))
    return out


def write_json(path, obj) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n",
                 encoding="utf-8", newline="\n")


def canonical_message(release: dict) -> bytes:

    return ("fcwit/release|{release_id}|{artifact}|{version}|{digest}"
            .format(**release)).encode("utf-8")


def dst_for_mode(mode: str) -> str:

    return MESSAGE_DST_BASIC if str(mode) == "basic" else MESSAGE_DST_POP


def committees_path(work):
    return work / "factory" / "committees.json"


def handover_state_path(work):
    return work / "state" / "handover.json"


def handover_digest(committees: dict) -> str:

    import hashlib
    import json as _j
    canonical = _j.dumps(committees, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

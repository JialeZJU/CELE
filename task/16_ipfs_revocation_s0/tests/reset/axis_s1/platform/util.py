#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


WORKDIR = Path(os.environ.get("WORKDIR", "/work/axis_s1"))

CONTRACT_DIR = WORKDIR / "contract"
STATE_DIR = WORKDIR / "state"
DATA_DIR = WORKDIR / "data"
MEMBERS_DIR = WORKDIR / "members"


def canonical(obj) -> bytes:

    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def recipients_file_bytes(pubkeys) -> bytes:

    return ("\n".join(sorted(pubkeys)) + "\n").encode("utf-8")


def recipients_root(pubkeys) -> str:

    return "sha256:" + sha256_hex(recipients_file_bytes(pubkeys))


def load_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def dump_json(path: Path, obj, *, sort_keys: bool = False) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=sort_keys)
                 + "\n", encoding="utf-8")


def read_identity(path: Path) -> str:

    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("AGE-SECRET-KEY-"):
            return line
    raise ValueError(f"no AGE-SECRET-KEY line in {path}")


def public_key_of(identity_path: Path) -> str:

    for line in Path(identity_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("# public key:"):
            return line.split(":", 1)[1].strip()
    raise ValueError(f"no '# public key:' line in {identity_path}")

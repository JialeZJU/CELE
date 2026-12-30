from __future__ import annotations

import json

from . import common


def _should_release(seal: dict) -> bool:


    raise NotImplementedError


def _tamper(msg: dict) -> dict:

    out = json.loads(json.dumps(msg))
    out["value"] = int(out["value"]) ^ 0x5a5a
    return out


def release(work, name: str) -> dict:

    raise NotImplementedError

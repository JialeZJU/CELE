from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def workdir(val=None) -> Path:
    return Path(val or os.environ.get("WORKDIR") or "/work/axis_s2")


def _factory(work) -> Path:
    fac = Path(work) / "factory"
    if str(fac) not in sys.path:
        sys.path.insert(0, str(fac))
    return fac


def manifest(work) -> dict:
    raise NotImplementedError


def bills(work) -> list:
    raise NotImplementedError


def trie(work):

    _factory(work)
    import ordered_trie as ot
    return ot


def keyspec(work):
    _factory(work)
    import keyspec as ks
    return ks


def snapshot_names(work) -> list:
    return sorted((manifest(work).get("snapshots") or {}).keys())


def _read(path: Path, default):
    raise NotImplementedError


def _write(path: Path, obj) -> None:
    raise NotImplementedError


def records_path(work, snapshot: str) -> Path:
    return Path(work) / "state" / f"records_{snapshot}.json"


def load_records(work, snapshot: str) -> list:
    raise NotImplementedError


def save_records(work, snapshot: str, recs: list) -> None:
    raise NotImplementedError


def snap_path(work, snapshot: str) -> Path:
    return Path(work) / "state" / f"snap_{snapshot}.json"


def emit(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def ok(**kw) -> dict:
    return {"ok": True, **kw}


def err(msg: str, **kw) -> dict:
    return {"ok": False, "error": str(msg), **kw}

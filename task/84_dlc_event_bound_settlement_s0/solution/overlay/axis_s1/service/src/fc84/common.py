from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def factory_dir(work) -> Path:
    return Path(work) / "factory"


def _ensure_proto(work):

    fac = str(factory_dir(work))
    if fac not in sys.path:
        sys.path.insert(0, fac)
    import dlc_proto
    return dlc_proto


def proto(work):
    return _ensure_proto(work)


def terms(work) -> dict:
    return json.loads((factory_dir(work) / "terms.json").read_text("utf-8"))


def announcements(work) -> dict:
    return json.loads((factory_dir(work) / "announcements.json").read_text("utf-8"))


def keys(work) -> dict:
    return json.loads((factory_dir(work) / "keys.json").read_text("utf-8"))


def oracle_pub(work) -> str:
    return keys(work)["oracle"]["pubkey"]


def escrow_pub(work) -> str:
    return keys(work)["escrow"]["pubkey"]


def contract(work, cid: str) -> dict:
    return terms(work)["contracts"][cid]


def chain(work) -> dict:
    return proto(work).load_chain(work)


def save_chain(work, chain: dict) -> None:
    proto(work).save_chain(work, chain)


def manager_path(work) -> Path:
    return Path(work) / "state" / "manager.json"


def load_manager(work) -> dict:
    p = manager_path(work)
    if not p.exists():
        return {"contracts": {}, "payouts": []}
    try:
        return json.loads(p.read_text("utf-8"))
    except json.JSONDecodeError:
        return {"contracts": {}, "payouts": []}


def save_manager(work, mgr: dict) -> None:
    p = manager_path(work)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(mgr, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    os.replace(tmp, p)


def record(work, cid: str) -> dict:
    mgr = load_manager(work)
    return mgr["contracts"].setdefault(cid, {"id": cid, "state": "new",
                                             "cets": {}, "bound_event_id": None})


def write_json(path, obj) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n",
                 encoding="utf-8", newline="\n")


def take_flag(work, name: str) -> bool:

    f = Path(work) / "runtime" / name
    if f.exists():
        try:
            f.unlink()
        except OSError:
            pass
        return True
    return False

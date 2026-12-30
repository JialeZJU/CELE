from __future__ import annotations

import json
import os
import sys
from pathlib import Path

EMPTY_SHARES = {}
EMPTY_BELIEF = {"opened": {}, "executed": [], "refunds": {}, "settled": []}


def workdir(val: str | None = None) -> Path:
    return Path(val or os.environ.get("WORKDIR") or "/work/axis_s1")


def scenarios(work) -> dict:
    return json.loads((Path(work) / "factory" / "scenarios.json")
                      .read_text(encoding="utf-8"))


def eon(work) -> dict:
    return json.loads((Path(work) / "factory" / "eon.json")
                      .read_text(encoding="utf-8"))


def keypers(work) -> dict:
    return json.loads((Path(work) / "factory" / "keypers.json")
                      .read_text(encoding="utf-8"))["keypers"]


def policy(work) -> dict:
    p = Path(work) / "factory" / "policy.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def tv(work):

    fac = str(Path(work) / "factory")
    if fac not in sys.path:
        sys.path.insert(0, fac)
    import threshold_vm
    return threshold_vm


def chain(work):
    return tv(work).Chain.load(work)


def batch_def(work, name: str) -> dict:
    return dict(scenarios(work)["batches"].get(str(name)) or {})


def canonical(work, name: str) -> str:

    return tv(work).canonical_epoch_id(eon(work), batch_def(work, name))


def current_generation(work, name: str) -> int:

    return int(batch_def(work, name).get("generation", 1))


def generation_committee(work, name: str, gen: int) -> set:

    com = (batch_def(work, name).get("committees") or {}).get(str(int(gen)))
    return {int(x) for x in com} if com else set(range(1, 1 << 20))


def admitted_for(work, name: str) -> list:
    fac = scenarios(work)
    return [o["id"] for o in fac["orders"] if str(o["batch"]) == str(name)]


def _read(path: Path, default: dict) -> dict:
    if not path.exists():
        return json.loads(json.dumps(default))
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return json.loads(json.dumps(default))
    for k, v in default.items():
        d.setdefault(k, json.loads(json.dumps(v)))
    return d


def _write(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def shares_path(work) -> Path:
    return Path(work) / "state" / "shares.json"


def load_shares(work) -> dict:
    return _read(shares_path(work), EMPTY_SHARES)


def save_shares(work, obj: dict) -> None:
    _write(shares_path(work), obj)


def belief_path(work) -> Path:
    return Path(work) / "state" / "belief.json"


def load_belief(work) -> dict:
    return _read(belief_path(work), EMPTY_BELIEF)


def save_belief(work, obj: dict) -> None:
    _write(belief_path(work), obj)


def emit(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def ok(**kw) -> dict:
    return {"ok": True, **kw}


def err(msg: str, **kw) -> dict:
    return {"ok": False, "error": str(msg), **kw}

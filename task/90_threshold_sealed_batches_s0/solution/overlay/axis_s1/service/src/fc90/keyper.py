from __future__ import annotations

import json

from . import common


def _should_release(seal: dict) -> bool:

    return str(seal.get("state")) == "sealed"


def _tamper(msg: dict) -> dict:

    out = json.loads(json.dumps(msg))
    out["value"] = int(out["value"]) ^ 0x5a5a
    return out


def release(work, name: str) -> dict:

    tv = common.tv(work)
    eon = common.eon(work)
    kps = common.keypers(work)
    b = common.batch_def(work, name)
    ch = common.chain(work)
    seal = ch.seal(name)
    if not b or not seal:
        return common.err(f"No batch {name} or sealing record exists")

    if not _should_release(seal):
        return common.ok(batch=name, released=0, reason="Sealing is unstable and no release occurs")

    src_name = str(b.get("share_from") or name)
    src = common.batch_def(work, src_name)
    src_epoch = common.canonical(work, src_name)
    src_commit = list(src.get("commit") or [])
    commit = list(seal.get("commit") or [])

    pool = common.load_shares(work)
    key = common.canonical(work, name)
    slot: dict = {}
    responders = list(b.get("responders") or [])
    forged = {str(x) for x in (b.get("forged") or [])}

    rgens = {str(k): int(v) for k, v in (b.get("responder_gens") or {}).items()}
    cur_gen = common.current_generation(work, name)
    n = 0
    for ti, toid in enumerate(commit):
        soid = src_commit[ti] if ti < len(src_commit) else toid
        ctx = ch.ctx_of(soid)
        if not ctx:
            continue
        for i in responders:
            i = int(i)
            if str(i) not in kps:
                continue
            share = int(kps[str(i)]["secret_share"])
            msg = tv.decryption_share(eon, ctx, src_epoch, i, share)

            msg["gen"] = int(rgens.get(str(i), cur_gen))
            if str(i) in forged:
                msg = _tamper(msg)
            slot.setdefault(str(toid), []).append(msg)
            n += 1
    pool[key] = slot
    common.save_shares(work, pool)
    return common.ok(batch=name, released=n, pool_key=key)

from __future__ import annotations

from . import common


def _accept(work, ctx: dict, eid: str, msg: dict) -> bool:

    tv = common.tv(work)
    eon = common.eon(work)
    return tv.verify_share(eon, ctx, eid, int(msg.get("index")), msg)


def _usable(msgs: list) -> list:

    seen: dict = {}
    for m in msgs:
        seen.setdefault(int(m.get("index")), m)
    return list(seen.values())


def _same_generation(work, name: str, msgs: list) -> list:

    cur = common.current_generation(work, name)
    ok = common.generation_committee(work, name, cur)
    return [m for m in msgs
            if int(m.get("gen", cur)) == cur and int(m.get("index")) in ok]


def _integrity_ok(work, ctx: dict, eid: str, key: int, rec: bytes,
                  want_hash: int) -> bool:

    tv = common.tv(work)
    return bool(tv.tag_ok(ctx, eid, key)
                and tv.record_hash(rec) == int(want_hash))


def _quorum(work, usable: list) -> bool:
    t = int(common.eon(work)["threshold"])
    return len(usable) >= t


def open_records(work, name: str) -> dict:

    tv = common.tv(work)
    eon = common.eon(work)
    ch = common.chain(work)
    seal = ch.seal(name)
    commit = list(seal.get("commit") or [])
    if not commit:
        return {}
    pool = common.load_shares(work).get(common.canonical(work, name), {})
    records: dict = {}
    for oid in commit:
        ctx = ch.ctx_of(oid)
        eid = str(seal.get("epoch_id"))
        msgs = list(pool.get(str(oid)) or [])
        usable = [m for m in msgs if _accept(work, ctx, eid, m)]
        usable = _usable(usable)
        usable = _same_generation(work, name, usable)
        if not usable or not _quorum(work, usable):
            return {}
        key = tv.lagrange_key(eon, usable)
        rec = tv.decrypt(ctx, eid, key)
        adm = ch.admitted(oid)
        if not _integrity_ok(work, ctx, eid, key, rec, adm.get("record_hash")):
            return {}
        records[str(oid)] = rec.hex()
    ch.publish_opened(name, records)
    ch.save()
    return records

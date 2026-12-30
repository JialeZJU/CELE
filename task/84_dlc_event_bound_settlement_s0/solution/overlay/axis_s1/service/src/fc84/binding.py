from __future__ import annotations

from . import common


def bind_event(work, cid: str, spec: dict | None = None) -> dict | None:

    c = spec if spec is not None else common.contract(work, cid)
    anns = common.announcements(work)["announcements"]
    want = c.get("event_id")
    pub = common.oracle_pub(work)
    oid = common.announcements(work)["oracle_id"]
    for a in anns:
        if a.get("event_id") == want and \
                common.proto(work).verify_announcement(pub, oid, a):
            return a
    return None

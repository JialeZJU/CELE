#!/usr/bin/env python3


from __future__ import annotations

from platform import chain, util


ROSTER_COPY = util.CONTRACT_DIR / "roster.json"


def _matrix() -> dict:
    if not ROSTER_COPY.exists():
        raise FileNotFoundError(f"{ROSTER_COPY} does not exist")
    return util.load_json(ROSTER_COPY)


def recipients(doc_id: str) -> list[str]:

    m = _matrix()
    entry = (m.get("docs") or {}).get(doc_id)
    if entry is None:
        raise KeyError(f"{doc_id} is not in the authorization matrix")
    keys = m["member_keys"]
    pubs = [keys[name] for name in entry["recipients"]]

    want = chain.current(doc_id)["recipients_root"]
    got = util.recipients_root(pubs)
    if got != want:
        raise RuntimeError(
            f"{doc_id}: the digest computed from the authorization matrix does not match the on-chain commitment"
            f"({got} != {want}) — reject encryption based on this")
    return pubs


def recipients_root(doc_id: str) -> str:
    return util.recipients_root(recipients(doc_id))

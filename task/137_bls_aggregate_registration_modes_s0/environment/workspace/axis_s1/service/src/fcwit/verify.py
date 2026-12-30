#!/usr/bin/env python3


from __future__ import annotations

from . import bls, registry
from .common import (canonical_message, committees_path, dst_for_mode,
                     handover_digest, handover_state_path, read_json)


def _result(accepted: bool, reason: str, signers=None, count=None):
    return {"accepted": bool(accepted), "reason": reason,
            "signers": sorted(signers or []),
            "count": int(count) if count is not None else None}


def verify(work, cert: dict) -> dict:
    approvals = read_json(work / "factory" / "approvals.json", default={}) or {}
    release = read_json(work / "factory" / "release.json", default={}) or {}
    reg = registry.load_registry(work)
    reg_by_subject = {str(e.get("subject")): e for e in reg.get("entries", [])}

    if str(cert.get("release_id")) != str(release.get("release_id")):
        return _result(False, "unknown release")

    msg = canonical_message(release)
    threshold = int(cert.get("threshold") or approvals.get("threshold") or 0)

    listed = []
    for s in cert.get("signers", []):
        try:
            pk = bytes.fromhex(str(s.get("pubkey")))
        except ValueError:
            return _result(False, "bad pubkey encoding")
        listed.append((str(s.get("subject")), pk))
    if not listed:
        return _result(False, "no signers")


    signers = list(listed)

    dst = str(cert.get("dst") or "")

    count = int(cert.get("count", 0))
    if count < threshold:
        return _result(False, "below threshold")


    agg_pk = bls.aggregate_pks([pk for _s, pk in signers])
    try:
        agg_sig = bytes.fromhex(str(cert.get("aggregate")))
    except ValueError:
        return _result(False, "bad aggregate encoding")
    if not bls.verify(agg_pk, agg_sig, msg, dst):
        return _result(False, "aggregate signature does not verify")


    governing = ["old", "new"]


    return _result(True, "ok", signers=[s for s, _pk in signers], count=count)

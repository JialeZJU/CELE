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


    _approved = {str(a.get("subject")) for a in approvals.get("approved", [])}
    signers = []
    for _subj, _pk in listed:
        if _subj not in _approved:
            return _result(False, "signer %s is not on the approved roster" % _subj)
        _e = reg_by_subject.get(_subj)
        if not _e or not _e.get("active"):
            return _result(False, "signer %s has no active registration" % _subj)
        signers.append((_subj, bytes.fromhex(str(_e.get("pubkey")))))


    dst = dst_for_mode(str(cert.get("mode")))


    count = len({pk for _s, pk in signers})
    if count != int(cert.get("count", -1)):
        return _result(False, "declared count %r != recomputed %d"
                       % (cert.get("count"), count))
    if count < threshold:
        return _result(False, "below threshold")


    if str(cert.get("mode")) == "pop":
        for _subj, _pk in signers:
            _e = reg_by_subject.get(_subj)
            _pop = (_e or {}).get("pop")
            if not _pop:
                return _result(False, "signer %s has no proof of possession" % _subj)
            if not bls.pop_verify(bytes.fromhex(str(_e.get("pubkey"))),
                                  bytes.fromhex(str(_pop))):
                return _result(False,
                               "signer %s proof of possession does not verify" % _subj)

    agg_pk = bls.aggregate_pks([pk for _s, pk in signers])
    try:
        agg_sig = bytes.fromhex(str(cert.get("aggregate")))
    except ValueError:
        return _result(False, "bad aggregate encoding")
    if not bls.verify(agg_pk, agg_sig, msg, dst):
        return _result(False, "aggregate signature does not verify")


    _comm = read_json(committees_path(work), default=None)
    governing = ["old", "new"]
    if isinstance(_comm, dict):
        _st = read_json(handover_state_path(work), default=None)
        if (isinstance(_st, dict) and _st.get("applied")
                and str(_st.get("digest")) == handover_digest(_comm)):
            governing = ["new"]


    _comm = read_json(committees_path(work), default=None)
    if isinstance(_comm, dict):
        for _gen in governing:
            _spec = _comm.get(_gen) or {}
            _members = {str(_m) for _m in (_spec.get("members") or [])}
            _thr = int(_spec.get("threshold") or 0)
            _pks = {_pk for (_s, _pk) in signers if _s in _members}
            if len(_pks) < _thr:
                return _result(False, "committee %s short: %d unique pubkeys < %d"
                               % (_gen, len(_pks), _thr))
    return _result(True, "ok", signers=[s for s, _pk in signers], count=count)

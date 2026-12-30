#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import certs, registry, verify as V
from .common import (committees_path, handover_digest, handover_state_path,
                     read_json, work_dir, write_json)


def _emit(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, sort_keys=True))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fcwit")
    ap.add_argument("--work", default=None)
    sp = ap.add_subparsers(dest="op", required=True)
    sp.add_parser("register")
    p_cert = sp.add_parser("certify")
    p_cert.add_argument("--release-id", default=None)
    p_ver = sp.add_parser("verify")
    p_ver.add_argument("--cert", required=True)
    sp.add_parser("audit")
    sp.add_parser("handover")
    a = ap.parse_args(argv)

    work = Path(a.work) if a.work else work_dir()

    if a.op == "register":
        out = registry.build_registry(work)
        entries = out.get("entries", [])
        _emit({"op": "register", "entries": len(entries),
               "active": sum(1 for e in entries if e.get("active"))})
        return 0

    if a.op == "certify":
        cert = certs.certify(work, a.release_id)
        _emit({"op": "certify", "certificate": cert})
        return 0

    if a.op == "verify":
        cert = read_json(a.cert, default=None)
        if not isinstance(cert, dict):
            _emit({"op": "verify", "accepted": False, "reason": "unreadable certificate",
                   "signers": [], "count": None})
            return 0
        res = V.verify(work, cert)
        res["op"] = "verify"
        _emit(res)
        return 0

    if a.op == "handover":
        comm = read_json(committees_path(work), default=None)
        if not isinstance(comm, dict):
            _emit({"op": "handover", "applied": False, "reason": "no committees"})
            return 0
        st = {"applied": True, "release_id": comm.get("handover_release_id"),
              "digest": handover_digest(comm)}
        write_json(handover_state_path(work), st)
        _emit({"op": "handover", "applied": True, "digest": st["digest"]})
        return 0

    if a.op == "audit":
        reg = registry.load_registry(work)
        entries = reg.get("entries", [])
        cert = read_json(certs.certificate_path(work), default=None)
        _emit({"op": "audit", "registry": len(entries),
               "active": sum(1 for e in entries if e.get("active")),
               "certificate": bool(cert)})
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())

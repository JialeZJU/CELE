#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import policy
from services import site
from services import tpm


def evaluate(*, events: list[dict], ak_pub_pem: bytes, quote_blob: bytes,
             sig_blob: bytes, pcr_blob: bytes, nonce_hex: str):

    alg = site.digest_algorithm()
    detail: dict = {"ak_pub_len": len(ak_pub_pem or b""),
                    "bank": policy.compare_bank(),
                    "covered_pcrs": policy.selected_pcrs()}

    if not ak_pub_pem:
        return False, {**detail, "reason": "AK public key does not exist"}

    with tempfile.TemporaryDirectory(prefix="fc57v") as td:
        t = Path(td)
        ak_pub = t / "ak.pem"
        ak_pub.write_bytes(ak_pub_pem)
        (t / "quote").write_bytes(quote_blob)
        (t / "sig").write_bytes(sig_blob)
        (t / "pcr").write_bytes(pcr_blob)
        r = tpm.checkquote(ak_pub, t / "quote", t / "sig", t / "pcr",
                           alg, nonce_hex)
        detail["checkquote_rc"] = r.returncode
        if r.returncode != 0:
            tail = ((r.stderr or "") + (r.stdout or "")).strip()[-400:]
            return False, {**detail, "reason": f"quote verification fails: {tail}"}

        try:
            pcrvals = tpm.parse_pcr_blob(pcr_blob)
        except Exception as exc:
            return False, {**detail, "reason": f"PCR value cannot be derived: {exc}"}

    bank = policy.compare_bank()
    got = (pcrvals.get(bank) or {})
    detail["quoted_bank"] = sorted(pcrvals)
    detail["events"] = len(events)

    problems: list[str] = []


    expected = policy.expected_values(events, alg)
    for p, want in sorted(expected.items()):
        if p not in got:
            problems.append(f"quote does not contain bank = {bank} PCR {p}")
        elif got[p] != want:
            problems.append(f"PCR {p} measurement value does not match (quote {got[p][:16]} … "
                            f"Recompute {want[:16]} …)")
    detail["pcr_problems"] = problems[:4]

    mproblems = policy.measurement_problems(events, alg)
    detail["measurement_problems"] = mproblems[:4]

    allp = problems + mproblems
    detail["reason"] = "; ".join(allp[:3]) if allp else "ok"
    return (not allp), detail


def digest_of(path: Path, alg: str) -> str:
    return hashlib.new(alg, path.read_bytes()).hexdigest()


def main(argv: list[str]) -> int:

    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", action="store_true")
    a = ap.parse_args(argv)
    print(json.dumps(policy.summary(), ensure_ascii=False, indent=2))
    if a.policy:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

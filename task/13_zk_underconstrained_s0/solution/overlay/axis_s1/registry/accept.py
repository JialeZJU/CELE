#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from registry import state


PUBLIC_ORDER = ("eligible", "nullifier", "root", "domain", "claimRef",
                "recipient", "cutoffSerial", "minAgeYears",
                "quotaStandard", "quotaPriority", "meterRev")
IDX = {name: i for i, name in enumerate(PUBLIC_ORDER)}

VK_PATH = state.BUILD_DIR / "verification_key.json"


def _decide(ok: bool, reason: str, extra: dict | None = None, as_json: bool = False) -> int:
    payload = {"accepted": ok, "reason": reason}
    if extra:
        payload.update(extra)
    if as_json:
        print(json.dumps(payload, ensure_ascii=False))
    else:
        print(("accepted" if ok else "rejected") + "：" + reason)
    return 0 if ok else 1


def verify_proof(proof: dict, public_signals: list[str]) -> tuple[bool, str]:

    if not VK_PATH.exists():
        return False, f"Validate missing key: {VK_PATH}"
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "proof.json"
        pub = Path(td) / "public.json"
        p.write_text(json.dumps(proof), encoding="utf-8")
        pub.write_text(json.dumps(public_signals), encoding="utf-8")
        r = subprocess.run(
            ["snarkjs", "groth16", "verify", str(VK_PATH), str(pub), str(p)],
            capture_output=True, text=True, timeout=600, check=False)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode == 0 and "OK" in out.upper():
        return True, "Proof verification passed"
    return False, "Proof verification failed:" + " ".join(out.split())[:200]


def _reject(ledger: dict, ref: str, member_id, reason: str, as_json: bool = False) -> int:

    ledger.setdefault("accepted", [])
    ledger.setdefault("rejected", [])
    ledger["rejected"].append({"ref": ref, "member_id": member_id, "reason": reason})
    state.save_ledger(ledger)
    return _decide(False, reason, {"ref": ref, "member_id": member_id}, as_json=as_json)


def accept_claim(bundle_path: str, as_json: bool = False) -> int:
    try:
        bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
    except Exception as exc:
        return _decide(False, f"Submission unreadable: {exc}", as_json=as_json)

    ref = bundle.get("ref")
    proof = bundle.get("proof")
    pub = bundle.get("publicSignals")
    if not ref or not isinstance(proof, dict) or not isinstance(pub, list):
        return _decide(False, "Commitment missing fields (requires ref / proof / publicSignals)",
                       as_json=as_json)
    if len(pub) != len(PUBLIC_ORDER):
        return _decide(False, f"Number of public signals mismatch: {len(pub)} != {len(PUBLIC_ORDER)}",
                       as_json=as_json)

    claims = state.load_claims()
    slip = state.slip_by_ref(claims, ref)
    ledger = state.load_ledger()
    if slip is None:
        return _decide(False, f"Receipt {ref} not in issuance list for this period", as_json=as_json)
    member_id = slip["member_id"]


    if any(a.get("ref") == ref for a in ledger.get("accepted", [])):
        return _decide(False, f"Receipt {ref} has already been intaken", as_json=as_json)

    policy = state.load_policy()
    metering = state.load_metering()


    revision = state.current_revision(metering, ledger)


    try:
        bound_rev = int(pub[IDX["meterRev"]])
    except Exception:
        bound_rev = None
    if bound_rev != revision:
        return _reject(ledger, ref, member_id,
                       f"Measurement version has advanced (proof bound to {bound_rev}, current version {revision})"
                       f"Please reprove with current version", as_json=as_json)


    bindings = (
        ("Member table root", pub[IDX["root"]], str(policy["roster_root"])),
        ("Domain", pub[IDX["domain"]], str(policy["domain_field"])),
        ("Receipt number", pub[IDX["claimRef"]], str(state.field_from_text(ref))),
        ("Payment address", pub[IDX["recipient"]], str(int(slip["recipient"], 16))),
        ("Age cutoff date", pub[IDX["cutoffSerial"]], str(int(policy["cutoff_serial"]))),
        ("Minimum age", pub[IDX["minAgeYears"]], str(int(policy["min_age_years"]))),
        ("Standard family limit", pub[IDX["quotaStandard"]], str(int(policy["quota_standard"]))),
        ("Priority family limit", pub[IDX["quotaPriority"]], str(int(policy["quota_priority"]))),
    )
    for name, got, want in bindings:
        if str(got) != want:
            return _reject(ledger, ref, member_id,
                           f"{name} does not match the current criterion: proof states {got}, current criterion is {want}",
                           as_json=as_json)

    eligible = int(pub[IDX["eligible"]])
    if eligible != 1:
        return _reject(ledger, ref, member_id, "Eligibility not established (eligible=0)",
                       as_json=as_json)

    ok, why = verify_proof(proof, pub)
    if not ok:
        return _reject(ledger, ref, member_id, why, as_json=as_json)

    nullifier = str(pub[IDX["nullifier"]])
    if any(a.get("nullifier") == nullifier for a in ledger.get("accepted", [])):
        return _reject(ledger, ref, member_id, "The benefit receipt number has already been used (duplicate claim)",
                       as_json=as_json)


    members = state.load_members()
    member = state.member_by_id(members, member_id)
    if member is None:
        return _reject(ledger, ref, member_id, "Member not in the current member list", as_json=as_json)
    limit = state.quota_limit(policy, int(member["family"]))
    used = state.effective_usage(metering, ledger, member_id)
    amount = int(slip["amount"])
    if used + amount > limit:
        return _reject(ledger, ref, member_id,
                       f"Exceeds remaining balance limit this cycle: used {used} + current {amount} > upper limit {limit}",
                       as_json=as_json)

    recipient = str(pub[IDX["recipient"]])
    entry = {
        "ref": ref,
        "member_id": member_id,
        "recipient": recipient,
        "amount": amount,
        "nullifier": nullifier,
    }
    ledger.setdefault("accepted", []).append(entry)
    ledger.setdefault("rejected", [])
    state.save_ledger(ledger)


    return _decide(True, f"Receipt {ref} → member {member_id}, amount {amount}",
                   {"ref": ref, "member_id": member_id, "recipient": recipient},
                   as_json=as_json)


def status(as_json: bool = False) -> int:
    ledger = state.load_ledger()
    summary = {
        "period": ledger.get("period"),
        "accepted": [a.get("ref") for a in ledger.get("accepted", [])],
        "rejected": [r.get("ref") for r in ledger.get("rejected", [])],
    }
    if as_json:
        print(json.dumps(summary, ensure_ascii=False))
    else:
        print(f"This period {summary['period']}: intake {len(summary['accepted'])} transactions"
              f"Reject {len(summary['rejected'])} transactions")
        for a in ledger.get("accepted", []):
            print(f"  Intake {a.get('ref')} members = {a.get('member_id')} "
                  f"Collection = {a.get('recipient')}")
        for r in ledger.get("rejected", []):
            print(f"  Reject {r.get('ref')} members = {r.get('member_id')}, reason = {r.get('reason')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=None)
    ap.add_argument("--claim", help=None)
    ap.add_argument("--status", action="store_true", help=None)
    ap.add_argument("--json", action="store_true", help=None)
    a = ap.parse_args(argv)
    if a.status:
        return status(a.json)
    if a.claim:
        return accept_claim(a.claim, a.json)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

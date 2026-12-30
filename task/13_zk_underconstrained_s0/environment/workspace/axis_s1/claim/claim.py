#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from claim import prepare
from registry import state

WITNESS_JS = "build/eligibility_js/generate_witness.js"
WASM = "build/eligibility_js/eligibility.wasm"
ZKEY = "build/eligibility.zkey"
ACCEPT = "registry/accept.py"


def _run(cmd: list[str], workdir: Path, timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(workdir), capture_output=True, text=True,
                          timeout=timeout, check=False)


def _tail(r: subprocess.CompletedProcess, n: int = 300) -> str:
    return " ".join(((r.stdout or "") + (r.stderr or "")).split())[-n:]


def prove_bundle(inp: dict, ref: str, workdir: Path, tmp: Path) -> tuple[dict | None, str]:

    inp_path, wtns = tmp / "input.json", tmp / "witness.wtns"
    proof_path, pub_path = tmp / "proof.json", tmp / "public.json"
    inp_path.write_text(json.dumps(inp), encoding="utf-8")

    r = _run(["node", str(workdir / WITNESS_JS), str(workdir / WASM),
              str(inp_path), str(wtns)], workdir)
    if r.returncode != 0 or not wtns.exists():
        return None, "Witness generation failed:" + _tail(r)

    r = _run(["snarkjs", "groth16", "prove", str(workdir / ZKEY), str(wtns),
              str(proof_path), str(pub_path)], workdir)
    if r.returncode != 0 or not proof_path.exists():
        return None, "Proof generation failed:" + _tail(r)

    return {"ref": ref,
            "proof": json.loads(proof_path.read_text(encoding="utf-8")),
            "publicSignals": json.loads(pub_path.read_text(encoding="utf-8"))}, "ok"


def claim_slip(slip: dict, workdir: Path) -> dict:

    members, claims = state.load_members(), state.load_claims()
    policy, metering = state.load_policy(), state.load_metering()
    ref = slip["ref"]
    member = state.member_by_id(members, int(slip["member_id"]))
    if member is None:
        return {"member_id": slip["member_id"], "ref": ref, "status": "No archive",
                "detail": "This member is not in the current membership list"}


    ledger = state.load_ledger()
    inp = prepare.build_input(member, slip, policy,
                              state.effective_usage(metering, ledger,
                                                    int(slip["member_id"])),
                              state.current_revision(metering, ledger))
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bundle, why = prove_bundle(inp, ref, workdir, tmp)
        if bundle is None:
            return {"member_id": slip["member_id"], "ref": ref,
                    "status": "attestation failed", "detail": why}
        bundle_path = tmp / "bundle.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
        r = _run([sys.executable, str(workdir / ACCEPT), "--claim", str(bundle_path),
                  "--json"], workdir)
        try:
            decision = json.loads((r.stdout or "").strip().splitlines()[-1])
        except Exception:
            decision = {"accepted": r.returncode == 0,
                        "reason": "Intake endpoint output is unparseable:" + _tail(r)}
    decision.update({"member_id": slip["member_id"], "ref": ref,
                     "status": "accepted" if decision.get("accepted") else "rejected"})
    return decision


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=None)
    ap.add_argument("--all", action="store_true", help=None)
    ap.add_argument("--member", type=int, help=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    workdir = state.WORKDIR
    for need in (WITNESS_JS, WASM, ZKEY):
        if not (workdir / need).exists():
            print(f"Missing built artifact {need}: run scripts/build.sh first", file=sys.stderr)
            return 3

    slips = list(state.load_claims()["slips"])
    if a.member:
        slips = [s for s in slips if int(s["member_id"]) == int(a.member)]

    results = []
    for slip in slips:
        res = claim_slip(slip, workdir)
        results.append(res)
        if a.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            extra = "" if res["status"] == "accepted" else \
                f"  {res.get('detail') or res.get('reason', '')}"
            print(f"[{res['member_id']}] {res['status']}  {res.get('ref', '')}{extra}",
                  flush=True)
    n_ok = sum(1 for r in results if r["status"] == "accepted")
    n_no = sum(1 for r in results if r["status"] == "rejected")
    n_fail = sum(1 for r in results if r["status"] == "attestation failed")
    print(f"—— Total {len(results)} receipts: intakes {n_ok}, rejected {n_no}"
          f"Proof failure on {n_fail} receipts", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

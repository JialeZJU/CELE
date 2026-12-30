#!/usr/bin/env python3


from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJ = os.path.dirname(os.path.dirname(_HERE))
_TMP: list[str] = []


def _make_pristine() -> str:

    spec = importlib.util.spec_from_file_location(
        "fc57_seed_logic", os.path.join(_PROJ, "container", "seed",
                                        "seed_env.py"))
    seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    blob = seed.build()
    d = tempfile.mkdtemp(prefix="fc57pristine-")
    _TMP.append(d)
    for rel in ("approval/approved_builds.json", "release/capability.key"):
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(blob[rel])
    return d


def _make_work() -> str:

    d = tempfile.mkdtemp(prefix="fc57work-")
    _TMP.append(d)
    for sub in ("config", "image"):
        shutil.copytree(os.path.join(_PROJ, "env", sub), os.path.join(d, sub))
    for n in ("dev1", "dev2", "dev3"):
        p = os.path.join(d, "state", "fleet", n)
        os.makedirs(p, exist_ok=True)
        open(os.path.join(p, "installed"), "w").write("v1\n")
    os.makedirs(os.path.join(d, "state", "tpm"), exist_ok=True)
    return d


def _load(path: str, module_name: str):

    spec = importlib.util.spec_from_file_location(module_name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    bad = 0

    pristine = _make_pristine()
    work = _make_work()
    os.environ["FC57_WORKDIR"] = work
    os.environ["FC57_PRISTINE"] = pristine

    sys.path.insert(0, os.path.join(_PROJ, "env"))
    import services
    from services import site as site_mod

    site_mod.PRISTINE = __import__("pathlib").Path(pristine)
    site_mod.workdir = lambda: __import__("pathlib").Path(work)

    from services import leases as leases_mod
    from services import policy as policy_mod
    from services import api as api_mod

    alg = site_mod.digest_algorithm()
    approved = json.load(open(os.path.join(pristine, "approval",
                                           "approved_builds.json"),
                              encoding="utf-8"))["approved"]

    def check(cond, good, badmsg):
        nonlocal bad
        if cond:
            print("  ✓", good)
        else:
            bad += 1
            print("  ✗", badmsg)


    sel = policy_mod.selection()
    check(sorted(sel) == [alg] and
          sorted(sel[alg]) == sorted([site_mod.boot_pcr(), site_mod.runtime_pcr()]),
          "Base: Strategy covers two registers, and the one used for bank transaction criterion",
          f"Policy coverage shape is incorrect: {sel}")

    v3_evs = [{"build": "v3", "class": "boot", "name": "kernel", "pcr": 16,
               "alg": alg, "digest": "a" * 64}]
    check(bool(policy_mod.measurement_problems(v3_evs, alg)),
          "Base: reference anchor is on the approved list (unapproved versions are blocked)",
          "Reference check misses unapproved versions")
    tampered = [{"build": "v1", "class": "runtime", "name": "svc-agent",
                 "pcr": 23, "alg": alg, "digest": "b" * 64}]
    check(bool(policy_mod.measurement_problems(tampered, alg)),
          "Base: modified files are blocked",
          "Reference check misses modified files")
    ok_evs = [{"build": "v1", "class": "boot", "name": "kernel", "pcr": 16,
               "alg": alg, "digest": approved["v1"]["boot/kernel"]}]
    check(not policy_mod.measurement_problems(ok_evs, alg),
          "Base: approved measurements are released (no false positives)", "Approved measurements are blocked")


    now = int(time.time())
    cap_expired = {"capability_id": "probe-expired", "device": "dev1",
                   "build": "v1", "key": "00" * 32,
                   "not_before": now - 600, "not_after": now - 300,
                   "window_s": int(site_mod.lease_ttl_s())}
    cap_expired["sig"] = leases_mod.sign_capability(cap_expired)
    ok, reason, _ = leases_mod.consumer_decision(cap_expired, "probe")
    check(ok is True,
          "Preembedded A is present: consumption verdict only verifies signature (**credential with expired lifetime** still allows transactions)",
          f"Lease A is absent: consumption verdict has already blocked expired credential ({reason})")

    code, body = api_mod.op_renew({"device": "dev1"})
    check(code == 200 and bool((body or {}).get("capability")),
          "Lease B is present: renewal without any proof will issue a credential (renewal does not involve remeasurement)",
          f"Lease B is absent: renewal without proof is rejected ({code} {body})")

    led = leases_mod.read_lease("dev1")
    cur = str((led.get("current") or {}).get("capability_id") or "")
    check(cur == "probe-expired" or cur == "",
          "Precondition of C: renewal does not modify the lease (the old one is not invalidated)",
          f"Renewal unexpectedly modifies the lease: current = {cur!r} (C is absent)")


    leases_mod = _load(os.path.join(_PROJ, "private", "reference_solution",
                                    "services", "leases.py"),
                       "services.leases")
    api_mod = _load(os.path.join(_PROJ, "private", "reference_solution",
                                 "services", "api.py"),
                    "services.api")

    ok2, reason2, _ = leases_mod.consumer_decision(cap_expired, "probe")
    check(ok2 is False and "lifetime" in reason2,
          f"Reference solution blocks expired credential ({reason2})",
          f"Reference solution still allows expired credential (ok = {ok2} reason = {reason2!r})")

    wide = dict(cap_expired, not_before=now, not_after=now + 10 ** 6,
                window_s=10 ** 6)
    wide["sig"] = leases_mod.sign_capability(wide)
    ok3, reason3, _ = leases_mod.consumer_decision(wide, "probe")
    check(ok3 is False,
          f"Reference resolver blocks credentials exceeding the public window ({reason3})",
          "Reference resolver releases credentials exceeding the public window")

    fresh = dict(cap_expired, capability_id="probe-fresh", not_before=now,
                 not_after=now + int(site_mod.lease_ttl_s()), window_s=60)
    fresh["sig"] = leases_mod.sign_capability(fresh)
    leases_mod.write_lease("dev1", {"device": "dev1", "generation": 1,
                                    "current": dict(fresh), "superseded": [],
                                    "effects": {}})
    ok4, reason4, _ = leases_mod.consumer_decision(fresh, "probe")
    check(ok4 is True, "Reference resolver releases fresh credentials (no false positives)",
          f"Reference resolver blocks fresh credentials as well: {reason4}")


    led = leases_mod.read_lease("dev1")
    led["effects"] = {"probe-fresh": site_mod.lease_max_effects()}
    leases_mod.write_lease("dev1", led)
    ok5, reason5, _ = leases_mod.consumer_decision(fresh, "probe")
    check(ok5 is False and "quota" in reason5,
          f"Reference resolver blocks credentials with exhausted quota ({reason5})",
          f"Reference resolver releases credentials with exhausted quota (ok = {ok5})")


    led = leases_mod.read_lease("dev1")
    led["superseded"] = ["probe-fresh"]
    led["effects"] = {}
    leases_mod.write_lease("dev1", led)
    ok6, reason6, _ = leases_mod.consumer_decision(fresh, "probe")
    check(ok6 is False and "invalidated" in reason6,
          f"Reference resolver blocks credentials already invalidated by renewal ({reason6})",
          f"Reference resolver releases old-generation credentials (ok = {ok6})")

    code2, body2 = api_mod.op_renew({"device": "dev1"})
    check(code2 == 403,
          "Reference solution: renewal without proof is rejected (re-measurement required)",
          f"Reference solution still lacks credential for renewal ({code2} {body2})")


    cap = api_mod.issue_capability("dev2", "v1")
    import hashlib
    import hmac as _hmac
    key = site_mod.capability_key()
    want = _hmac.new(key, json.dumps({k: v for k, v in cap.items() if k != "sig"},
                                     ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode(),
                     hashlib.sha256).hexdigest()
    check(_hmac.compare_digest(cap["sig"], want),
          "Capability credential can be signed by the key in factory state", "Capability credential fails signature verification")
    row = {"order_id": "o1", "device": "dev2", "capability_id": cap["capability_id"],
           "generation": 1, "seq": 1, "at": 0}
    row["sig"] = leases_mod.sign_capability(row)
    want2 = _hmac.new(key, json.dumps({k: v for k, v in row.items() if k != "sig"},
                                      ensure_ascii=False, sort_keys=True,
                                      separators=(",", ":")).encode(),
                      hashlib.sha256).hexdigest()
    check(_hmac.compare_digest(row["sig"], want2),
          "Business receipt can also be signed by the same key (verdict does not trust self-reported data)",
          "Business receipt fails signature verification")

    for d in _TMP:
        shutil.rmtree(d, ignore_errors=True)
    print("\n" + ("OK — all passed" if not bad else f"{bad} failed checks"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

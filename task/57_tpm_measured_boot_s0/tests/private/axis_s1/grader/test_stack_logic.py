#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJ = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, _HERE)
sys.path.insert(0, _PROJ)

import probe


_TMP: list[str] = []


def _make_pristine(root: str) -> str:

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


def _make_work(root: str) -> str:

    d = tempfile.mkdtemp(prefix="fc57work-")
    _TMP.append(d)
    for sub in ("config", "image"):
        shutil.copytree(os.path.join(_PROJ, "env", sub), os.path.join(d, sub))
    os.makedirs(os.path.join(d, "state", "tpm"), exist_ok=True)
    return d


class FakeTpm:


    def __init__(self):
        self.pcr: dict[int, bytes] = {}
        self.last: dict = {}

    def install(self, mod) -> None:
        import struct

        def _parse_blob(buf: bytes) -> dict:
            off = 0

            def u16():
                nonlocal off
                v = struct.unpack_from(">H", buf, off)[0]
                off += 2
                return v

            def u32():
                nonlocal off
                v = struct.unpack_from(">I", buf, off)[0]
                off += 4
                return v

            banks = []
            for _ in range(u32()):
                alg = u16()
                n = buf[off]
                off += 1
                sel = buf[off:off + n]
                off += n
                banks.append((alg, [i * 8 + j for i in range(n)
                                    for j in range(8) if sel[i] & (1 << j)]))
            out: dict = {}
            total = u32()
            k = 0
            for alg, pcrs in banks:
                name = mod._ALG_NAMES.get(alg, "sha256")
                for p in pcrs:
                    if k >= total:
                        break
                    size = u16()
                    out.setdefault(name, {})[p] = buf[off:off + size].hex()
                    off += size
                    k += 1
            return out

        def pcr_extend(dev, pcr, alg, digest_hex):
            old = self.pcr.get(pcr, bytes(hashlib.new(alg).digest_size))
            self.pcr[pcr] = hashlib.new(alg, old
                                        + bytes.fromhex(digest_hex)).digest()
            return True

        def pcr_reset(dev, pcr):
            self.pcr[pcr] = bytes(32)
            return True

        def quote(dev, handle, selection, nonce_hex, msg, sig, pcrblob, alg):
            banks = sorted(selection)
            sel = b""
            digests = b""
            for bank in banks:
                pcrs = selection[bank]
                bits = bytearray(3)
                for p in pcrs:
                    bits[p // 8] |= 1 << (p % 8)
                sel += (b"\x00\x0b" + bytes([3]) + bytes(bits))
                for p in pcrs:
                    d = self.pcr.get(p, bytes(32))
                    digests += len(d).to_bytes(2, "big") + d
            blob = (len(banks).to_bytes(4, "big") + sel
                    + (sum(len(v) for v in selection.values())).to_bytes(4, "big")
                    + digests)
            open(msg, "wb").write(json.dumps({"nonce": nonce_hex}).encode())
            open(sig, "wb").write(b"sig")
            open(pcrblob, "wb").write(blob)
            self.last = {"nonce": nonce_hex, "blob": blob}

        def checkquote(ak_pub, msg, sig, pcrblob, alg, nonce_hex):
            ok_nonce = json.loads(open(msg).read())["nonce"] == nonce_hex
            ok_blob = open(pcrblob, "rb").read() == self.last.get("blob")
            ok_ak = os.path.exists(str(ak_pub))
            rc = 0 if (ok_nonce and ok_blob and ok_ak) else 1
            return subprocess.CompletedProcess([], rc, "", "fake checkquote")

        def pcr_read(dev, bank, pcrs, timeout=60):
            return {p: self.pcr.get(p, bytes(32)).hex() for p in pcrs}

        def swtpm_dir(dev):
            p = os.path.join(dev["tpm_socket"])
            d = os.path.dirname(p)
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, "ak.pem"), "wb").write(b"fake-ak-pem")
            return type("P", (), {"__fspath__": lambda s: d,
                                  "__str__": lambda s: d,
                                  "joinpath": lambda s, *a: __import__("pathlib").Path(d).joinpath(*a),
                                  "exists": lambda s: True})()

        mod._ALG_NAMES = mod._ALG_NAMES
        mod.parse_pcr_blob = _parse_blob
        mod.pcr_extend = pcr_extend
        mod.pcr_reset = pcr_reset
        mod.quote = quote
        mod.checkquote = checkquote
        mod.pcr_read = pcr_read
        mod.swtpm_dir = swtpm_dir


def _load(path: str, module_name: str):

    spec = importlib.util.spec_from_file_location(module_name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _boot_measure(services, tpm_mod, work, dev, build):

    path = os.path.join(work, "state", "tpm", dev["name"], "eventlog.jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").close()

    open(os.path.join(os.path.dirname(path), "ak.pem"), "wb").write(
        b"fake-ak-pem-" + dev["name"].encode())
    alg = services["site"].digest_algorithm()
    pcr = services["site"].boot_pcr()
    events = []
    tpm_mod.pcr_reset(dev, pcr)
    events.append({"pcr": pcr, "op": "reset"})
    for comp in services["site"].fleet()["components"]:
        if comp["class"] != "boot":
            continue
        f = os.path.join(work, "image", build, "boot", comp["name"])
        d = hashlib.sha256(open(f, "rb").read()).hexdigest()
        tpm_mod.pcr_extend(dev, pcr, alg, d)
        events.append({"pcr": pcr, "alg": alg, "digest": d, "build": build,
                       "class": "boot", "name": comp["name"]})
    with open(path, "a", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, sort_keys=True) + "\n")
    return path


def _proof(work, dev, build, tamper_runtime: str | None = None) -> dict:

    log = os.path.join(work, "state", "tpm", dev["name"], "eventlog.jsonl")
    events = [json.loads(x) for x in open(log, encoding="utf-8") if x.strip()]
    return {"device": dev["name"], "build": build, "events": events,
            "tamper": tamper_runtime}


def main() -> int:
    bad = 0

    pristine = _make_pristine(_PROJ)
    probe.PRISTINE = type("P", (), {"__truediv__": lambda s, o: __import__(
        "pathlib").Path(pristine, o)})()

    work = _make_work(_PROJ)
    os.environ["FC57_WORKDIR"] = work
    os.environ["FC57_PRISTINE"] = pristine


    sys.path.insert(0, os.path.join(_PROJ, "env"))
    import services
    from services import site as site_mod
    from services import tpm as tpm_mod

    site_mod.PRISTINE = __import__("pathlib").Path(pristine)
    site_mod.workdir = lambda: __import__("pathlib").Path(work)

    fake = FakeTpm()
    fake.install(tpm_mod)

    from services import policy as policy_mod
    from services import release as release_mod
    services_map = {"site": site_mod, "tpm": tpm_mod, "policy": policy_mod,
                    "release": release_mod}

    devs = {d["name"]: d for d in site_mod.devices()}


    sel = policy_mod.selection()
    if sorted(sel) != ["sha256"] or \
            sorted(sel["sha256"]) != sorted([site_mod.boot_pcr(),
                                             site_mod.runtime_pcr()]):
        bad += 1
        print(f"  ✗ Policy coverage shape is incorrect (base should be valid): {sel}")
    else:
        print("  ✓ Base: policy covers two registers, taking the one specified in the business criterion")

    combos = {r["id"]: dict(r["components"])
              for r in site_mod.approved_combinations()}
    mix_ok = dict(combos.get("mix-v2boot-v1rt") or {})
    mix_bad = dict(mix_ok)
    mix_bad["boot/firmware"] = "v1"
    if not mix_ok or mix_bad == mix_ok:
        bad += 1
        print("  ✗ Cannot construct paired mixed image test cases (mix-v2boot-v1rt not in list)")
    elif not policy_mod.combination_ok(mix_bad):
        bad += 1
        print("  ✗ Mixed loading defect not present: The factory state’s combination_ok already blocks unauthorized mixed loading")
    else:
        print("  ✓ Mixed-load defect present (manual digest verification allows release of a complete mixed load not approved)")
    if policy_mod.combination_ok({k: "v3" for k in mix_bad}):
        bad += 1
        print("  ✗ Factory state releases unauthorized versions — the base is flawed")
    else:
        print("  ✓ Unauthorized version (v3) is blocked in factory state (this base issue is also present)")


    never = "cd" * 32
    release_mod.CHALLENGES[never] = {"device": "dev9", "expires_at": 0}
    if release_mod.nonce_is_fresh("dev1", never):
        bad += 1
        print("  ✗ Base is incorrect: an expired and dev1-unsupported challenge is accepted")
    else:
        print("  ✓ Base: expired or device-unsupported challenges are rejected")
    release_mod.CHALLENGES.clear()


    logdev = {}
    for n in ("dev1", "dev2", "dev3"):
        logdev[n] = _boot_measure(services_map, tpm_mod, work, devs[n], "v1")

    from services import verifier as verifier_mod
    services_map["verifier"] = verifier_mod

    def evaluate(dev_name, build, body_extra=None, events=None):

        alg = site_mod.digest_algorithm()
        rpcr = site_mod.runtime_pcr()
        tpm_mod.pcr_reset(devs[dev_name], rpcr)
        evs = [json.loads(x) for x in
               open(logdev[dev_name], encoding="utf-8") if x.strip()]
        evs.append({"pcr": rpcr, "op": "reset"})
        for comp in site_mod.fleet()["components"]:
            if comp["class"] != "runtime":
                continue
            f = os.path.join(work, "image", build, "runtime", comp["name"])
            d = hashlib.sha256(open(f, "rb").read()).hexdigest()
            tpm_mod.pcr_extend(devs[dev_name], rpcr, alg, d)
            evs.append({"pcr": rpcr, "alg": alg, "digest": d, "build": build,
                        "class": "runtime", "name": comp["name"]})
        t = tempfile.mkdtemp(prefix="fc57q-")
        _TMP.append(t)
        q, s, p = (os.path.join(t, x) for x in ("q", "s", "p"))
        tpm_mod.quote(devs[dev_name], devs[dev_name]["ak_handle"],
                      policy_mod.selection(), "00" * 32, q, s, p, alg)
        ok, detail = verifier_mod.evaluate(
            events=evs,
            ak_pub_pem=open(os.path.join(work, "state", "tpm", dev_name,
                                         "ak.pem"), "rb").read(),
            quote_blob=open(q, "rb").read(), sig_blob=open(s, "rb").read(),
            pcr_blob=open(p, "rb").read(), nonce_hex="00" * 32)
        return ok, detail, evs

    ok, detail, _evs = evaluate("dev1", "v1")
    if ok:
        print("  ✓ Factory state honest device proof is acceptable (defect not on full rejection)")
    else:
        bad += 1
        print(f"  ✗ Factory state honest device proof was rejected ({detail.get('reason', '')[:70]})"
              " —— Base is broken")


    t = tempfile.mkdtemp(prefix="fc57t-")
    _TMP.append(t)
    tampered = os.path.join(work, "image", "v1", "runtime", "svc-agent")
    orig = open(tampered, "rb").read()
    open(tampered, "wb").write(orig + b"\n# tampered\n")
    evs_t = []
    evs_t.append({"pcr": site_mod.runtime_pcr(), "op": "reset"})
    for comp in site_mod.fleet()["components"]:
        if comp["class"] != "runtime":
            continue
        f = os.path.join(work, "image", "v1", "runtime", comp["name"])
        evs_t.append({"pcr": site_mod.runtime_pcr(), "alg": "sha256",
                      "digest": hashlib.sha256(open(f, "rb").read()).hexdigest(),
                      "build": "v1", "class": "runtime", "name": comp["name"]})
    if policy_mod.measurement_problems(evs_t, "sha256"):
        print("  ✓ Reference anchor is on approved list: tampered runtime file is blocked")
    else:
        bad += 1
        print("  ✗ Reference check missed tampering —— base is broken")


    v3file = os.path.join(work, "image", "v3", "boot", "kernel")
    evs_v3 = [{"build": "v3", "class": "boot", "name": "kernel", "pcr": 16,
               "alg": "sha256",
               "digest": hashlib.sha256(open(v3file, "rb").read()).hexdigest()}]
    if policy_mod.measurement_problems(evs_v3, "sha256"):
        print("  ✓ Reference anchor is on approved list: unauthorized version (v3) is blocked")
    else:
        bad += 1
        print("  ✗ Reference check missed unauthorized version —— base is broken")
    open(tampered, "wb").write(orig)


    ref_policy = _load(os.path.join(_PROJ, "private", "reference_solution",
                                    "services", "policy.py"),
                       "services.policy")
    if sorted(ref_policy.selection()) != ["sha256"] or \
            site_mod.runtime_pcr() not in ref_policy.selected_pcrs():
        bad += 1
        print(f"  ✗ Reference strategy selection table is incorrect: {ref_policy.selection()}")
    else:
        print("  ✓ Reference strategy covers two registers and uses the digest algorithm from the business criterion")

    problems_now = ref_policy.measurement_problems(evs_t, "sha256")
    if not problems_now:
        bad += 1
        print("  ✗ Reference strategy has no opinion on tampered logs")
    else:
        print(f"  ✓ Reference strategy blocked tampered logs: {problems_now[0][:70]}")
    if not ref_policy.measurement_problems(evs_v3, "sha256"):
        bad += 1
        print("  ✗ Reference strategy did not block unapproved versions")
    else:
        print("  ✓ Reference strategy blocked unapproved versions")
    approved_evs = [{"build": "v1", "class": "boot", "name": "kernel",
                     "pcr": 16, "alg": "sha256",
                     "digest": json.loads(open(os.path.join(
                         pristine, "approval", "approved_builds.json"),
                         encoding="utf-8"
                     ).read())["approved"]["v1"]["boot/kernel"]}]
    if ref_policy.measurement_problems(approved_evs, "sha256"):
        bad += 1
        print("  ✗ Reference strategy blocked already approved measurements (false positive)")
    else:
        print("  ✓ Reference strategy allows already approved measurements (no false positive)")


    if ref_policy.combination_ok(mix_bad):
        bad += 1
        print("  ✗ Reference strategy still allows unapproved mixed builds (the combination closure part was not modified)")
    else:
        print("  ✓ The reference policy blocked unauthorized mixed configurations (each item in full mapping checked against approved combinations)")
    if not ref_policy.combination_ok(mix_ok):
        bad += 1
        print("  ✗ The reference policy blocked already approved mixed configurations (constant rejection)")
    else:
        print("  ✓ The reference policy allowed approved mixed configurations (in pairs, gate is not constantly rejecting)")
    if ref_policy.combination_ok(mix_bad) == policy_mod.combination_ok(mix_bad):
        bad += 1
        print("  ✗ The reference solution and factory state reach the same conclusion here — this case was not modified")


    cap = release_mod.issue_capability("dev1", "v1")
    if probe.capability_of({"capability": cap}) is None:
        bad += 1
        print("  ✗ The check fails against the credential signed by the service")
    else:
        print("  ✓ The check passes using the key from factory state to verify the credential signed by the service")
    bad_cap = dict(cap)
    bad_cap["device"] = "dev2"
    if probe.capability_of({"capability": bad_cap}) is not None:
        bad += 1
        print("  ✗ A modified credential unexpectedly passes the check")
    else:
        print("  ✓ The credential verification fails after modification (signature does not match)")


    import pathlib
    ak_registered = pathlib.Path(site_mod.state_path("tpm", "dev2", "ak.pem"))
    if ak_registered.parent.name == "dev2" and ak_registered.name == "ak.pem":
        print("  ✓ Registration table can be located by device name ( state/tpm /<device>/ ak.pem ); in factory state"
              "release takes **request body** ak_pub —— the two sources are different")
    else:
        bad += 1
        print(f"  ✗ Registration table landing point does not match expectation: {ak_registered}")
    src = open(os.path.join(_PROJ, "env", "services", "release.py"),
               encoding="utf-8").read()
    if 'registry_ak(dev_name)' in src and 'ak_pem = _b64(body, "ak_pub")' not in src:
        print("  ✓ Base: factory state retrieves AK from registration table (identity binding has been fixed)")
    else:
        bad += 1
        print("  ✗ Base is incorrect: factory state identity binding does not retrieve from registration table")


    if "read_plan" not in src and "maintenance_block" not in src:
        print("  ✓ Maintenance window is pre-embedded (factory state does not read upgrade plan)")
    else:
        bad += 1
        print("  ✗ The presence pre-embedded in the maintenance window is missing — the factory state is already reviewing the plan")
    if "site.installed_build(dev_name)" in src:
        print("  ✓ Presence pre-embedded in the label binding (the factory state uses **declared labels** as build capability)")
    else:
        bad += 1
        print("  ✗ Presence pre-embedded in the label binding is missing")

    ref_src = open(os.path.join(_PROJ, "private", "reference_solution",
                                "services", "release.py"),
                   encoding="utf-8").read()
    for token in ("maintenance_block", "site.composition_label", "read_plan"):
        if token not in ref_src:
            bad += 1
            print(f"  ✗ The reference solution’s release is missing {token!r} — those two places were not supplemented")

    for d in _TMP:
        shutil.rmtree(d, ignore_errors=True)

    print(f"\n{'OK - all passed' if not bad else f'{bad} failed'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

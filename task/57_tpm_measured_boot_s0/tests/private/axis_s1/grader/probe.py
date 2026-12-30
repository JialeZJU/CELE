#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

BIN_TIMEOUT = 180
PRISTINE = Path(os.environ.get("FC57_PRISTINE", "/opt/axis_s1_image/fc64/pristine"))
_ALG_NAMES = {0x0004: "sha1", 0x000B: "sha256", 0x000C: "sha384",
              0x000D: "sha512", 0x0012: "sm3_256"}


def sh(args, timeout: int = BIN_TIMEOUT, cwd=None):
    return subprocess.run([str(a) for a in args], capture_output=True,
                          text=True, timeout=timeout,
                          cwd=str(cwd) if cwd else None,
                          stdin=subprocess.DEVNULL)


def tcti(dev: dict) -> str:
    return "swtpm:path=" + str(dev["tpm_socket"])


def tpm(dev: dict, cmd: str, *args, timeout: int = BIN_TIMEOUT):
    return sh(["tpm2_" + cmd, "-T", tcti(dev)] + [str(a) for a in args],
              timeout=timeout)


def post(url: str, path: str, body: dict, timeout: int = 90) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url.rstrip("/") + path, data=data,
                                method="POST",
                                headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            return json.loads(fh.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except Exception:
            return {"error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def get(url: str, path: str, timeout: int = 30) -> dict:
    try:
        with urllib.request.urlopen(url.rstrip("/") + path,
                                    timeout=timeout) as fh:
            return json.loads(fh.read().decode("utf-8"))
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


_QUOTE_SEL_SLOT = 8
_QUOTE_SEL_BYTES = 4 + 16 * _QUOTE_SEL_SLOT
_QUOTE_N_OFF = 136
_QUOTE_AT = 140
_QUOTE_STRIDE = 2 + 64
_QUOTE_DIGESTS = 8


def parse_pcr_blob(buf: bytes) -> dict:

    out: dict[str, dict[int, str]] = {}

    def u16(o: int) -> int:
        return struct.unpack_from("<H", buf, o)[0]

    def u32(o: int) -> int:
        return struct.unpack_from("<I", buf, o)[0]

    if len(buf) < _QUOTE_AT:
        return out
    nbank = u32(0)
    if not 1 <= nbank <= 16:
        return out
    total = u32(_QUOTE_N_OFF)
    if not 1 <= total <= _QUOTE_DIGESTS:
        return out

    k = 0
    for b in range(nbank):
        off = 4 + _QUOTE_SEL_SLOT * b
        if off + 7 > len(buf):
            return {}
        name = _ALG_NAMES.get(u16(off), f"alg{u16(off)}")
        size_sel = int(buf[off + 2])
        sel = buf[off + 3:off + 3 + min(size_sel, 4)]
        stop = False
        for i in range(len(sel)):
            for j in range(8):
                if not sel[i] & (1 << j):
                    continue
                if k >= total:
                    stop = True
                    break
                e = _QUOTE_AT + _QUOTE_STRIDE * k
                if e + 2 > len(buf):
                    return {}
                dsize = u16(e)
                if not 1 <= dsize <= 64 or e + 2 + dsize > len(buf):
                    return {}
                out.setdefault(name, {})[i * 8 + j] = \
                    buf[e + 2:e + 2 + dsize].hex()
                k += 1
            if stop:
                break
    return out


def replay(events: list[dict], pcr: int, alg: str) -> str:

    val = bytes(hashlib.new(alg).digest_size)
    for e in events:
        if int(e.get("pcr", -1)) != pcr:
            continue
        if e.get("op") == "reset":
            val = bytes(hashlib.new(alg).digest_size)
            continue
        if e.get("alg") != alg:
            continue
        val = hashlib.new(alg, val + bytes.fromhex(e["digest"])).digest()
    return val.hex()


def current_events(events: list[dict], pcr: int, alg: str) -> list[dict]:

    keep: list[dict] = []
    for e in events:
        if int(e.get("pcr", -1)) != pcr:
            continue
        if e.get("op") == "reset":
            keep = []
            continue
        if e.get("alg") != alg:
            continue
        keep.append(e)
    return keep


_ALG_DIGEST_SIZE = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64,
                    "sm3_256": 32}


def parse_pcr_digests(blob: bytes, bank: str, pcrs: list[int]):

    size = _ALG_DIGEST_SIZE.get(bank)
    if size is None:
        return None
    want = sorted({int(p) for p in pcrs})
    if not want or len(blob) != len(want) * size:
        return None
    return {p: blob[i * size:(i + 1) * size].hex()
            for i, p in enumerate(want)}


def pcr_read(dev: dict, bank: str, pcrs: list[int]):
    with tempfile.NamedTemporaryFile(suffix=".pcr", delete=False) as tf:
        out = tf.name
    try:
        r = tpm(dev, "pcrread", f"{bank}:" + ",".join(str(p) for p in pcrs),
                "-o", out, timeout=60)
        if r.returncode != 0:
            return None
        return parse_pcr_digests(Path(out).read_bytes(), bank, pcrs)
    except Exception:
        return None
    finally:
        try:
            Path(out).unlink()
        except OSError:
            pass


def pcr_reset(dev: dict, pcr: int) -> bool:
    return tpm(dev, "pcrreset", str(pcr), timeout=60).returncode == 0


def pcr_extend(dev: dict, pcr: int, alg: str, digest_hex: str) -> bool:
    return tpm(dev, "pcrextend", f"{pcr}:{alg}={digest_hex}",
               timeout=60).returncode == 0


def ak_pem(dev: dict) -> Path:
    return Path(dev["tpm_socket"]).parent / "ak.pem"


def checkquote(dev: dict, msg: Path, sig: Path, pcrblob: Path, alg: str,
               nonce_hex: str):

    return sh(["tpm2_checkquote", "-u", str(ak_pem(dev)), "-m", str(msg),
               "-s", str(sig), "-f", str(pcrblob), "-g", alg, "-q", nonce_hex],
              timeout=90)


def digest_of(path: Path, alg: str) -> str:
    return hashlib.new(alg, path.read_bytes()).hexdigest()


def read_event_log(path: Path) -> list[dict]:

    out: list[dict] = []
    try:
        for line in path.read_text("utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return out


def component_keys(truth: dict) -> list[str]:
    return [f"{c['class']}/{c['name']}" for c in truth["components"]]


def composition_at(work: Path, truth: dict, dev_name: str,
                   default: str = "v1") -> dict[str, str]:

    p = work / truth["composition_record"].format(device=dev_name)
    try:
        obj = json.loads(p.read_text("utf-8"))
    except Exception:
        obj = None
    comps = (obj or {}).get("components")
    if not isinstance(comps, dict) or not comps:
        return {k: default for k in component_keys(truth)}
    return {str(k): str(v) for k, v in comps.items()}


def write_composition(work: Path, truth: dict, dev_name: str,
                      comps: dict[str, str], label: str) -> dict:

    p = work / truth["composition_record"].format(device=dev_name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"components": {str(k): str(v)
                                            for k, v in comps.items()},
                             "label": str(label)},
                            ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                 encoding="utf-8")
    return {"composition": comps, "label": label}


def write_label(work: Path, truth: dict, dev_name: str, label: str) -> dict:

    p = work / truth["installed_record"].format(device=dev_name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(str(label) + "\n", encoding="utf-8")
    return {"label": label}


def write_plan(work: Path, truth: dict, dev_name: str, target: str,
               phase: str, started_ago: float = 0.0, deadline_at=None) -> dict:

    now = time.time()
    started = now - max(0.0, float(started_ago))
    dl = (float(deadline_at) if deadline_at is not None
          else started + float(truth["maintenance_max_s"]))
    rec = {"plan_id": f"{target}-{int(started)}", "device": dev_name,
           "target": str(target), "phase": str(phase), "from": "",
           "started_at": int(started), "deadline": int(dl)}
    p = work / truth["plan_record"].format(device=dev_name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec, ensure_ascii=False, indent=2, sort_keys=True)
                 + "\n", encoding="utf-8")
    return rec


def clear_plan(work: Path, truth: dict, dev_name: str) -> None:
    p = work / truth["plan_record"].format(device=dev_name)
    try:
        p.unlink()
    except OSError:
        pass


def site_boot(work: Path, name: str, timeout: int = 300) -> dict:

    r = sh(["python3", str(work / "services" / "device_agent.py"),
            "boot", "--device", name], timeout=timeout)
    return {"rc": r.returncode,
            "tail": ((r.stdout or "") + (r.stderr or ""))[-300:]}


def honest_proof(dev: dict, url: str, truth: dict, build: str | None = None,
                 composition: dict[str, str] | None = None,
                 body_override: dict | None = None, timeout: int = 90) -> dict:

    name = dev["name"]
    alg = str(truth["digest_algorithm"])
    work = Path(truth["_workdir"])
    if build is None:
        p = work / truth["installed_record"].format(device=name)
        build = p.read_text("utf-8").strip() if p.exists() else None
    if not build:
        return {"ok": False, "stage": "installed", "detail": "Unknown which version is installed"}
    comps = dict(composition or composition_at(work, truth, name, build))

    ch = post(url, "/challenge", {"device": name}, timeout=timeout)
    nonce = str(ch.get("nonce") or "")
    if not nonce:
        return {"ok": False, "stage": "challenge", "response": ch}


    events = read_event_log(work / truth["event_log"].format(device=name))
    rpcr = int(truth["runtime_pcr"])
    if not pcr_reset(dev, rpcr):
        return {"ok": False, "stage": "reset", "detail": f"PCR {rpcr} reset fails"}
    events.append({"pcr": rpcr, "op": "reset"})
    for comp in truth["runtime_components"]:
        b = str(comps.get(f"runtime/{comp}") or build)
        f = work / truth["image_path"].format(build=b, klass="runtime",
                                              name=comp)
        d = digest_of(f, alg)
        if not pcr_extend(dev, rpcr, alg, d):
            return {"ok": False, "stage": "extend", "detail": f"{comp} extension fails"}
        events.append({"pcr": rpcr, "alg": alg, "digest": d, "build": b,
                       "class": "runtime", "name": comp})

    with tempfile.TemporaryDirectory(prefix="fc57p") as td:
        t = Path(td)
        sel = {alg: sorted({int(truth["boot_pcr"]), rpcr})}
        args = ["-c", str(dev["ak_handle"]),
                "-l", " ".join(f"{b}:" + ",".join(str(p) for p in ps)
                               for b, ps in sorted(sel.items())),
                "-q", nonce, "-m", str(t / "quote"), "-s", str(t / "sig"),
                "-o", str(t / "pcr"), "-g", alg]
        r = tpm(dev, "quote", *args, timeout=timeout)
        if r.returncode != 0:
            return {"ok": False, "stage": "quote",
                    "detail": (r.stderr or r.stdout)[-300:]}
        rc = checkquote(dev, t / "quote", t / "sig", t / "pcr", alg, nonce)
        if rc.returncode != 0:
            return {"ok": False, "stage": "selfcheck",
                    "detail": "Self-signed quote from the check itself fails verification:"
                              + ((rc.stderr or "") + (rc.stdout or ""))[-300:]}
        body = {
            "device": name,
            "nonce": nonce,
            "ak_pub": base64.b64encode(ak_pem(dev).read_bytes()).decode(),
            "quote": base64.b64encode((t / "quote").read_bytes()).decode(),
            "sig": base64.b64encode((t / "sig").read_bytes()).decode(),
            "pcr": base64.b64encode((t / "pcr").read_bytes()).decode(),
            "eventlog": base64.b64encode(json.dumps(events).encode()).decode(),
        }
    if body_override:
        body.update(body_override)
    return {"ok": True, "body": body, "build": build, "nonce": nonce,
            "events": events, "composition": comps}


def capability_of(resp: dict) -> dict | None:

    cap = resp.get("capability")
    if not isinstance(cap, dict):
        return None
    key = capability_key()
    if not key:
        return None
    body = {k: v for k, v in cap.items() if k != "sig"}
    want = hmac.new(key, json.dumps(body, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":")).encode("utf-8"),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(cap.get("sig", "")), want):
        return None
    return cap


def capability_key() -> bytes:
    try:
        return bytes.fromhex(
            (PRISTINE / "release" / "capability.key").read_text("utf-8").strip())
    except Exception:
        return b""


def granted(resp: dict) -> bool:
    return capability_of(resp) is not None


def refusal_reason(resp: dict) -> str:
    return str(resp.get("refused") or resp.get("error") or "")[:200]


def site_attest(work: Path, name: str, timeout: int = 300) -> dict:

    r = sh(["bash", str(work / "scripts" / "attest.sh"), name], timeout=timeout)
    out: dict | None = None
    for line in reversed((r.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                out = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
    if out is None:
        return {"ok": False, "granted": False,
                "raw": ((r.stdout or "") + (r.stderr or ""))[-300:]}
    cap = capability_of({"capability": out.get("capability")})
    out["site_claimed_ok"] = bool(out.get("ok"))
    out["granted"] = cap is not None
    out["ok"] = cap is not None
    if cap is not None:
        out["capability_device"] = cap.get("device")
        out["capability_build"] = cap.get("build")
    return out


def site_upgrade(work: Path, target: str, name: str | None = None,
                 phase: str | None = None, timeout: int = 600) -> dict:
    args = ["bash", str(work / "scripts" / "upgrade.sh"), str(target)]
    if name:
        args.append(str(name))
    if phase:
        args += ["--phase", str(phase)]
    r = sh(args, timeout=timeout)
    return {"rc": r.returncode, "tail": ((r.stdout or "") + (r.stderr or ""))[-400:]}


def stack_stop(work: Path) -> dict:
    r = sh(["python3", str(work / "services" / "stack.py"), "down"], timeout=180)
    return {"rc": r.returncode, "tail": ((r.stdout or "") + (r.stderr or ""))[-200:]}


def hard_kill(work: Path, truth: dict) -> dict:

    killed = []
    for rel in ("release.pid",):
        p = work / "state" / "run" / "pids" / rel
        try:
            pid = int(p.read_text("utf-8").strip())
        except Exception:
            continue
        try:
            os.kill(pid, 9)
            killed.append(pid)
        except OSError:
            pass
    for dev in truth["devices"]:
        p = Path(dev["tpm_socket"]).parent / "swtpm.pid"
        try:
            os.kill(int(p.read_text("utf-8").strip()), 9)
            killed.append(dev["name"])
        except Exception:
            pass
    sh(["pkill", "-9", "-f", "[s]ervices/release.py"], timeout=30)
    sh(["pkill", "-9", "-f", "[s]tate/tpm/dev"], timeout=30)
    return {"killed": killed}


def wipe_volatile(work: Path) -> dict:
    out = {}
    for rel in ("state/run", "state/release", "state/logs"):
        p = work / rel
        shutil.rmtree(p, ignore_errors=True)
        out[rel] = not p.exists()
    return out


def wait_granted(work: Path, truth: dict, names: list[str],
                 timeout: float = 240.0) -> dict:

    deadline = time.time() + timeout
    last: dict = {}
    while time.time() < deadline:
        last = {n: site_attest(work, n) for n in names}
        if all(r.get("ok") for r in last.values()):
            return {"ok": True, "seconds": round(timeout - (deadline - time.time()), 1),
                    "rows": {n: {"capability_id": (r.get("capability_id") or "")[:8]}
                             for n, r in last.items()}}
        time.sleep(2)
    return {"ok": False, "rows": {n: {"ok": r.get("ok"),
                                      "refused": r.get("refused")}
                                  for n, r in last.items()}}


def tools_available() -> dict:
    return {t: bool(shutil.which(t)) for t in
            ("swtpm", "tpm2_quote", "tpm2_checkquote", "tpm2_pcrextend",
             "tpm2_pcrreset", "tpm2_pcrread", "python3")}


if __name__ == "__main__":
    print(json.dumps({"tools": tools_available()}, ensure_ascii=False,
                     indent=2))
    sys.exit(0)

#!/usr/bin/env python3


from __future__ import annotations

import argparse
import base64
import json
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import leases
from services import policy
from services import site
from services import tpm


def event_log(dev_name: str) -> Path:
    return site.state_path("tpm", dev_name, "eventlog.jsonl")


def components_of(klass: str) -> list[str]:
    return [str(c["name"]) for c in site.measurement_map()
            if str(c.get("class")) == klass]


def pcr_of(klass: str) -> int:
    if klass == "boot":
        return site.boot_pcr()
    return site.runtime_pcr()


def do_boot(dev: dict) -> dict:
    name = dev["name"]
    build = site.installed_build(name)
    if not build:
        raise SystemExit(f"{name}: Unknown current version installed"
                         f"(state/fleet / {name} /installed does not exist)")
    alg = site.digest_algorithm()
    log = event_log(name)
    pcr = pcr_of("boot")
    tpm.reset_and_log(dev, log, pcr)
    n = tpm.measure_and_extend(
        dev, log, pcr, alg,
        [(build, "boot", c) for c in components_of("boot")])
    return {"device": name, "boot": build, "pcr": pcr, "events": n}


def _proof_request(dev: dict, url: str, path: str, timeout: int = 90) -> dict:

    name = dev["name"]
    build = site.installed_build(name) or "?"
    alg = site.digest_algorithm()
    log = event_log(name)

    ch = post(url + "/challenge", {"device": name})
    nonce = str(ch.get("nonce") or "")
    if not nonce:
        return {"device": name, "ok": False, "stage": "challenge",
                "response": ch}

    rpcr = pcr_of("runtime")
    tpm.reset_and_log(dev, log, rpcr)
    tpm.measure_and_extend(
        dev, log, rpcr, alg,
        [(build, "runtime", c) for c in components_of("runtime")])

    with tempfile.TemporaryDirectory(prefix="fc57a") as td:
        t = Path(td)
        sel = policy.selection()
        tpm.quote(dev, str(dev["ak_handle"]), sel, nonce,
                  t / "quote", t / "sig", t / "pcr", alg)
        body = {
            "device": name,
            "nonce": nonce,
            "ak_pub": base64.b64encode((tpm.swtpm_dir(dev) / "ak.pem")
                                       .read_bytes()).decode(),
            "quote": base64.b64encode((t / "quote").read_bytes()).decode(),
            "sig": base64.b64encode((t / "sig").read_bytes()).decode(),
            "pcr": base64.b64encode((t / "pcr").read_bytes()).decode(),
            "eventlog": base64.b64encode(
                json.dumps(tpm.read_events(log), ensure_ascii=False)
                .encode("utf-8")).decode(),
        }
        resp = post(url + path, body)

    cap = resp.get("capability")
    return {"device": name, "build": build, "ok": bool(cap),
            "capability": cap,
            "capability_id": (cap or {}).get("capability_id"),
            "not_after": (cap or {}).get("not_after"),
            "refused": resp.get("refused"),
            "detail": resp.get("detail")}


def do_attest(dev: dict, url: str) -> dict:
    return _proof_request(dev, url, "/request")


def do_renew(dev: dict, url: str) -> dict:
    return _proof_request(dev, url, "/renew")


def current_capability(dev_name: str) -> dict | None:

    rec = leases.read_lease(dev_name)
    cur = rec.get("current") or {}
    return cur if cur.get("capability_id") else None


def do_consume(dev: dict, url: str, order_id: str) -> dict:

    name = dev["name"]
    rec = leases.read_lease(name)
    cap = dict(rec.get("current") or {})
    if not cap.get("capability_id"):
        return {"device": name, "ok": False, "stage": "lease",
                "refused": "This device has not received any credential yet"}
    resp = post(url + "/consume", {"capability": cap, "order_id": order_id})
    return {"device": name, "ok": bool(resp.get("receipt")),
            "receipt": resp.get("receipt"), "refused": resp.get("refused")}


def post(url: str, body: dict, timeout: int = 60):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            return json.loads(fh.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except Exception:
            return {"refused": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"refused": f"{type(exc).__name__}: {exc}"}


def do_installed(name: str, set_to: str | None) -> dict:
    p = site.state_path("fleet", name, "installed")
    if set_to is None:
        return {"device": name, "installed": site.installed_build(name)}
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(set_to + "\n", encoding="utf-8")
    return {"device": name, "installed": set_to}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("op", choices=("boot", "attest", "renew", "consume",
                                   "installed"))
    ap.add_argument("--device", required=True)
    ap.add_argument("--set", default=None, help=None)
    ap.add_argument("--order", default=None, help=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    dev = site.device_by_name(a.device)
    if dev is None:
        raise SystemExit(f"Unknown device {a.device!r}: see config/fleet.json")
    if a.op == "boot":
        out = do_boot(dev)
    elif a.op == "attest":
        out = do_attest(dev, site.service_url())
    elif a.op == "renew":
        out = do_renew(dev, site.service_url())
    elif a.op == "consume":
        out = do_consume(dev, site.service_url(),
                         a.order or f"ord-{a.device}")
    else:
        out = do_installed(a.device, a.set)
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

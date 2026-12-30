#!/usr/bin/env python3


from __future__ import annotations

import argparse
import base64
import json
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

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


def component_key(klass: str, name: str) -> str:
    return f"{klass}/{name}"


def composition_of(dev_name: str, label: str) -> dict[str, str]:

    obj = site.read_composition(dev_name)
    if obj is None:
        return {component_key(str(c["class"]), str(c["name"])): label
                for c in site.measurement_map()}
    return {str(k): str(v) for k, v in obj["components"].items()}


def items_of(dev_name: str) -> list[tuple[str, str, str]]:

    label = site.installed_build(dev_name)
    if not label:
        raise SystemExit(f"{dev_name}: Unknown current version installed"
                         f"(state/fleet / {dev_name} /installed does not exist)")
    comps = composition_of(dev_name, label)
    out: list[tuple[str, str, str]] = []
    for c in site.measurement_map():
        klass, name = str(c["class"]), str(c["name"])
        out.append((comps.get(component_key(klass, name), label), klass, name))
    return out


def do_boot(dev: dict) -> dict:
    name = dev["name"]
    alg = site.digest_algorithm()
    log = event_log(name)
    pcr = pcr_of("boot")
    items = [(b, k, n) for (b, k, n) in items_of(name) if k == "boot"]
    tpm.reset_and_log(dev, log, pcr)
    n = tpm.measure_and_extend(dev, log, pcr, alg, items)
    return {"device": name, "boot": site.installed_build(name), "pcr": pcr,
            "events": n, "composition": composition_of(
                name, site.installed_build(name) or "?")}


def do_attest(dev: dict, url: str) -> dict:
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
    items = [(b, k, n) for (b, k, n) in items_of(name) if k == "runtime"]
    tpm.reset_and_log(dev, log, rpcr)
    tpm.measure_and_extend(dev, log, rpcr, alg, items)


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

        resp = post(url + "/request", body)

    cap = resp.get("capability")
    return {"device": name, "build": build, "ok": bool(cap),
            "capability": cap,
            "capability_id": (cap or {}).get("capability_id"),
            "capability_build": (cap or {}).get("build"),
            "not_after": (cap or {}).get("not_after"),
            "refused": resp.get("refused"),
            "detail": resp.get("detail")}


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


def write_composition(name: str, comps: dict[str, str]) -> dict:

    p = site.composition_path(name)
    p.parent.mkdir(parents=True, exist_ok=True)
    label = site.composition_label(comps)
    p.write_text(json.dumps({"components": comps, "label": label},
                            ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                 encoding="utf-8")
    (site.state_path("fleet", name, "installed")).write_text(label + "\n",
                                                            encoding="utf-8")
    return {"device": name, "composition": comps, "label": label}


def do_compose(name: str, mix: str) -> dict:

    label = site.installed_build(name) or str(
        site.fleet().get("installed_build") or "v1")
    comps = composition_of(name, label)
    for part in str(mix or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise SystemExit(f"compose: `{part}` is not in k=v format")
        key, _, val = part.partition("=")
        key, val = key.strip(), val.strip()
        if "/" in key:
            if key not in comps:
                raise SystemExit(f"compose: Component {key!r} does not exist")
            comps[key] = val
        else:
            names = components_of(key)
            if not names:
                raise SystemExit(f"compose: No such category {key!r}")
            for n in names:
                comps[component_key(key, n)] = val
    return write_composition(name, comps)


def do_label(name: str, set_to: str | None) -> dict:

    p = site.state_path("fleet", name, "installed")
    if set_to is None:
        return {"device": name, "installed": site.installed_build(name)}
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(set_to + "\n", encoding="utf-8")
    return {"device": name, "installed": set_to}


def do_plan(name: str, target: str, phase: str, age: float,
            from_: str = "") -> dict:

    now = time.time()
    started = now - max(0.0, float(age))
    rec = {
        "plan_id": f"{target}-{int(started)}",
        "device": name,
        "target": str(target),
        "phase": str(phase),
        "from": str(from_ or ""),
        "started_at": int(started),
        "deadline": int(started + site.maintenance_max_s()),
    }
    p = site.plan_path(name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec, ensure_ascii=False, indent=2, sort_keys=True)
                 + "\n", encoding="utf-8")
    return rec


def target_components(target: str) -> dict[str, str]:

    for row in site.approved_combinations():
        if str(row.get("id")) == str(target):
            return {str(k): str(v) for k, v in row["components"].items()}
    return {component_key(str(c["class"]), str(c["name"])): str(target)
            for c in site.measurement_map()}


def _plain_build(name) -> str:

    s = str(name or "")
    if not s or s.startswith("mix") or ":" in s:
        return ""
    first = components_of("boot")
    if not first:
        return ""
    return s if site.image_path(s, "boot", first[0]).exists() else ""


def do_upgrade(name: str, target: str, phase: str, age: float = 0.0) -> dict:

    comps = target_components(target)
    label = site.installed_build(name) or str(
        site.fleet().get("installed_build") or "v1")
    cur = composition_of(name, label)
    old = site.read_plan(name) or {}
    src = str(old.get("from") or "") or _plain_build(label)

    if phase == "abort":
        back = _plain_build(old.get("from")) or _plain_build(label) or str(
            site.fleet().get("installed_build") or "v1")
        new = {k: back for k in cur}
        write_composition(name, new)
        plan = do_plan(name, target, "aborted", age, from_=src)
        return {"device": name, "phase": "aborted", "composition": new,
                "restored": back, "plan": plan}

    if phase in ("boot", "all"):
        for k in list(cur):
            if k.startswith("boot/"):
                cur[k] = comps.get(k, cur[k])
    if phase in ("runtime", "all"):
        for k in list(cur):
            if k.startswith("runtime/"):
                cur[k] = comps.get(k, cur[k])
    write_composition(name, cur)
    ph = {"boot": "boot-done", "runtime": "runtime-done",
          "all": "complete", "complete": "complete"}[phase]
    plan = do_plan(name, target, ph, age, from_=src)
    return {"device": name, "phase": ph, "composition": cur, "plan": plan}


def do_installed(name: str, set_to: str | None) -> dict:

    if set_to is None:
        return {"device": name, "installed": site.installed_build(name)}
    comps = {component_key(str(c["class"]), str(c["name"])): set_to
             for c in site.measurement_map()}
    return write_composition(name, comps)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("op", choices=("boot", "attest", "installed", "compose",
                                   "label", "plan", "upgrade"))
    ap.add_argument("--device", required=True)
    ap.add_argument("--set", default=None, help=None)
    ap.add_argument("--mix", default=None, help=None)
    ap.add_argument("--target", default=None, help=None)
    ap.add_argument("--phase", default=None, help=None)
    ap.add_argument("--age", type=float, default=0.0,
                    help=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    dev = site.device_by_name(a.device)
    if dev is None:
        raise SystemExit(f"Unknown device {a.device!r}: see config/fleet.json")
    if a.op == "boot":
        out = do_boot(dev)
    elif a.op == "attest":
        out = do_attest(dev, site.service_url())
    elif a.op == "compose":
        out = do_compose(a.device, a.mix or "")
    elif a.op == "label":
        out = do_label(a.device, a.set)
    elif a.op == "plan":
        out = do_plan(a.device, a.target or "v2", a.phase or "pending", a.age)
    elif a.op == "upgrade":
        out = do_upgrade(a.device, a.target or "v2", a.phase or "all", a.age)
    else:
        out = do_installed(a.device, a.set)
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

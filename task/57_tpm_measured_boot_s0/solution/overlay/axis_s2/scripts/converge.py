#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import device_agent
from services import leases
from services import site
from services import stack


def service_up(timeout: float = 30) -> bool:
    return stack.wait_service(timeout)


def attest(name: str) -> dict:
    return device_agent.do_attest(site.device_by_name(name), site.service_url())


def converge(timeout: float = 240) -> dict:
    if not stack.wait_service(5):
        stack.start_tpm()
        stack.start_release()
        if not service_up(30):
            return {"converged": False, "stage": "service",
                    "detail": "The release service is not starting"}
    stack.boot_devices()

    names = [d["name"] for d in site.devices()]
    url = site.service_url()
    deadline = time.time() + timeout
    last: dict = {}
    while time.time() < deadline:
        last = {n: device_agent.do_attest(site.device_by_name(n), url)
                for n in names}
        if all(r.get("ok") for r in last.values()):
            break
        time.sleep(2)
    if not all(r.get("ok") for r in last.values()):
        return {"converged": False, "stage": "attest",
                "rows": {n: {"ok": r.get("ok"), "refused": r.get("refused")}
                         for n, r in last.items()}}


    business: dict = {}
    for n in names:
        r = device_agent.do_consume(site.device_by_name(n), url,
                                    f"converge-{n}")
        business[n] = {"ok": r.get("ok"), "refused": r.get("refused")}
    if not all(v["ok"] for v in business.values()):
        return {"converged": False, "stage": "consume", "rows": business}

    guard: dict = {}

    dev = "dev2"
    old_cap = dict((leases.read_lease(dev).get("current") or {}))
    before = device_agent.post(url + "/consume",
                               {"capability": old_cap, "order_id": "pre-renew"})
    renew = device_agent.do_renew(site.device_by_name(dev), url)
    after = device_agent.post(url + "/consume",
                              {"capability": old_cap, "order_id": "post-renew"})
    guard["old_before_renew_ok"] = bool(before.get("receipt"))
    guard["old_after_renew_refused"] = not bool(after.get("receipt"))
    guard["renew_ok"] = bool(renew.get("ok"))

    newc = device_agent.do_consume(site.device_by_name(dev), url, "post-renew-new")
    guard["new_after_renew_ok"] = bool(newc.get("ok"))

    dev3 = "dev3"
    device_agent.do_installed(dev3, "v3")
    device_agent.do_boot(site.device_by_name(dev3))
    u = device_agent.do_attest(site.device_by_name(dev3), url)
    guard["unapproved_build_granted"] = bool(u.get("ok"))


    device_agent.do_installed(dev3, "v1")
    for n in names:
        device_agent.do_boot(site.device_by_name(n))
        device_agent.do_attest(site.device_by_name(n), url)
    return {"converged": True, "granted": sorted(names),
            "business": business, "guard": guard}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=os.environ.get("FC57_WORKDIR", "/work/axis_s2"))
    a = ap.parse_args(argv)
    out = converge()
    print(json.dumps(out, ensure_ascii=False))
    if not out.get("converged"):
        return 1
    g = out.get("guard") or {}
    if g and (not g.get("old_before_renew_ok")
              or not g.get("old_after_renew_refused")
              or not g.get("new_after_renew_ok")
              or g.get("unapproved_build_granted")):
        print(f"Converged, but the door is not closed: {g}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

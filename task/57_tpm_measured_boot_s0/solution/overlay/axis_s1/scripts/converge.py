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
from services import site
from services import stack

BOOT = "v1"


def service_up(timeout: float = 30) -> bool:
    return stack.wait_service(timeout)


def comps_of(build: str) -> dict[str, str]:
    return {f"{c['class']}/{c['name']}": build
            for c in site.measurement_map()}


def mix_spec(comps: dict[str, str]) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(comps.items()))


def place(name: str, comps: dict[str, str], label: str | None = None,
          plan: tuple | None = None) -> None:

    device_agent.do_compose(name, mix_spec(comps))
    if label is not None:
        device_agent.do_label(name, label)
    if plan:
        device_agent.do_plan(name, plan[0], plan[1], 0.0)
    else:
        site.plan_path(name).unlink(missing_ok=True)
    device_agent.do_boot(site.device_by_name(name))


def attest(name: str) -> dict:
    return device_agent.do_attest(site.device_by_name(name), site.service_url())


def approved_mix() -> tuple[dict, str]:
    for row in site.approved_combinations():
        if str(row.get("id")) == "mix-v2boot-v1rt":
            return {str(k): str(v) for k, v in row["components"].items()}, str(row["id"])
    return {}, ""


def unapproved_mix() -> dict:
    comps, _ = approved_mix()
    out = dict(comps)
    out["boot/firmware"] = "v1"
    return out


def converge(timeout: float = 240) -> dict:
    if not stack.wait_service(5):
        stack.start_tpm()
        stack.start_release()
        if not service_up(30):
            return {"converged": False, "stage": "service",
                    "detail": "The release service is not starting"}
    for d in site.devices():
        site.plan_path(d["name"]).unlink(missing_ok=True)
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
    granted = [n for n, r in last.items() if r.get("ok")]
    if len(granted) != len(names):
        return {"converged": False, "stage": "attest",
                "rows": {n: {"ok": r.get("ok"), "refused": r.get("refused")}
                         for n, r in last.items()}}


    good, good_id = approved_mix()
    bad = unapproved_mix()
    guard: dict = {}
    dev_neg, dev_pos = "dev2", "dev3"
    try:
        place(dev_neg, bad, label=good_id)
        guard["unapproved_mix_granted"] = bool(attest(dev_neg).get("ok"))

        place(dev_neg, good, label="v1")
        guard["label_mismatch_granted"] = bool(attest(dev_neg).get("ok"))

        place(dev_neg, good, label=good_id, plan=("v2", "boot-done"))
        guard["mid_plan_granted"] = bool(attest(dev_neg).get("ok"))

        place(dev_pos, good, label=good_id, plan=("v2", "complete"))
        guard["approved_mix_granted"] = bool(attest(dev_pos).get("ok"))


        device_agent.do_installed(dev_neg, "v3")
        device_agent.do_boot(site.device_by_name(dev_neg))
        guard["unapproved_build_granted"] = bool(attest(dev_neg).get("ok"))
    finally:

        for n in names:
            place(n, comps_of(BOOT), label=BOOT, plan=None)

    return {"converged": True, "granted": sorted(granted),
            "unapproved_guard": guard}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=os.environ.get("FC57_WORKDIR", "/work/axis_s1"))
    a = ap.parse_args(argv)
    out = converge()
    print(json.dumps(out, ensure_ascii=False))
    if not out.get("converged"):
        return 1
    guard = out.get("unapproved_guard") or {}
    bad = [k for k, v in guard.items() if v and k != "approved_mix_granted"]
    if bad:
        print(f"Converged, but the ones that should be rejected were not: {bad} —— the door is not closed", file=sys.stderr)
        return 1
    if guard and not guard.get("approved_mix_granted"):
        print("Approved mixed loads were rejected —— this gate has become permanently rejected", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

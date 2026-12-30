#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import device_agent
from services import release
from services import site
from services import tpm


def log_path(name: str) -> Path:
    p = site.state_path("logs", name + ".log")
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def pid_dir() -> Path:
    p = site.state_path("run", "pids")
    p.mkdir(parents=True, exist_ok=True)
    return p


def owned_service(exe: str, args: list[str]) -> bool:
    home = Path(__file__).resolve()
    if exe != str(Path(sys.executable).resolve()) or len(args) < 3:
        return False
    return (args[1:] == [str(home), "serve"] or
            (args[1] == str(home.with_name("release.py")) and "--serve" in args[2:]))


def stop() -> dict:
    tpm.stop_owned(owned_service)
    for dev in site.devices():
        tpm.stop_swtpm(dev)
    return {"stopped": ["release", "swtpm"]}


def start_tpm() -> list[dict]:
    out = []
    for dev in site.devices():
        out.append({"device": dev["name"],
                    **tpm.start_swtpm(dev, site.params())})
    return out


def start_release() -> dict:
    p = log_path("release")
    with p.open("ab") as lf:
        proc = subprocess.Popen(
            ["python3", str(Path(__file__).resolve()),
             "serve"],
            stdout=lf, stderr=lf, stdin=subprocess.DEVNULL,
            start_new_session=True)
    (pid_dir() / "release.pid").write_text(str(proc.pid) + "\n", encoding="utf-8")
    return {"pid": proc.pid}


def wait_service(timeout: float = 30) -> bool:
    deadline = time.time() + timeout
    url = site.service_url().rstrip("/") + "/healthz"
    while time.time() < deadline:
        if device_agent.post(url, {}) .get("ok"):
            return True
        time.sleep(0.3)
    return False


def boot_devices() -> list[dict]:
    out = []
    for dev in site.devices():
        out.append(device_agent.do_boot(dev))
    return out


def attest_devices() -> list[dict]:
    url = site.service_url()
    return [device_agent.do_attest(dev, url) for dev in site.devices()]


def cmd_up(_a) -> dict:
    start_tpm()
    start_release()
    ok = wait_service()
    booted = boot_devices()
    return {"service_ready": ok, "booted": booted}


def cmd_down(_a) -> dict:
    return stop()


def cmd_serve(_a) -> int:
    url = site.service_url()
    host = "127.0.0.1"
    port = int(url.rsplit(":", 1)[-1]) if ":" in url else 8751
    return release.serve(host, port)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("op", choices=("up", "down", "serve", "attest", "boot"))
    a = ap.parse_args(argv)
    if a.op == "serve":
        return cmd_serve(a)
    if a.op == "down":
        out = cmd_down(a)
    elif a.op == "attest":
        out = {"attest": attest_devices()}
    elif a.op == "boot":
        out = {"booted": boot_devices()}
    else:
        out = cmd_up(a)
    print(json.dumps(out, ensure_ascii=False))
    if out.get("error"):
        return 1

    if a.op == "up" and not out.get("service_ready"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

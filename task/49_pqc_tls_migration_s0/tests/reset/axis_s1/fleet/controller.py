#!/usr/bin/env python3


from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(os.environ.get("WORKDIR", "/work/axis_s1"))


def load() -> dict:
    import yaml
    return yaml.safe_load((ROOT / "fleet" / "fleet.yaml").read_text(encoding="utf-8"))


def count_matching(path: Path, field: str, value: str) -> int:
    if not path.exists():
        return 0
    n = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if str(obj.get(field)) == value:
            n += 1
    return n


def event(cfg: dict, **ev) -> None:
    p = ROOT / str(cfg.get("events", "state/fleet-events.jsonl"))
    p.parent.mkdir(parents=True, exist_ok=True)
    ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **ev}
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(ev, ensure_ascii=False) + "\n")


def do_action(cfg: dict) -> None:
    act = cfg.get("action") or {}
    rc = act.get("replace_client") or {}
    if rc:
        src, dst = ROOT / rc["src"], ROOT / rc["dst"]
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755)
        with (ROOT / "state" / "clients.yaml").open("a", encoding="utf-8") as fh:
            fh.write(f"# {time.strftime('%Y-%m-%dT%H:%M:%S')} "
                     f"fleet: {rc['dst']} <- {rc['src']}\n")
        event(cfg, action="replace_client", dst=rc["dst"], src=rc["src"])
        print(f"[fleet] replaced {rc['dst']} with {rc['src']}", flush=True)

    rg = act.get("restart_gateway") or {}
    if rg:
        name, cfgf = str(rg["name"]), str(rg["config"])
        subprocess.run(f"pkill -f 'gw.py --config {ROOT}/{cfgf}'", shell=True)
        time.sleep(0.5)


        with (ROOT / "state" / f"gw-{name}.stderr.log").open("a", encoding="utf-8") as fh:
            subprocess.Popen(
                ["python3", str(ROOT / "gateway" / "gw.py"),
                 "--config", str(ROOT / cfgf)],
                stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
        event(cfg, action="restart_gateway", name=name, config=cfgf)
        print(f"[fleet] restarted {name} ({cfgf})", flush=True)


def main() -> int:
    cfg = load()
    watch = ROOT / str(cfg["watch"])
    field = str(cfg["trigger"]["field"])
    value = str(cfg["trigger"]["value"])
    want = int(cfg["trigger"]["count"])
    poll = float(cfg.get("poll_s", 1))
    fired = False
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    event(cfg, action="watch", watch=str(cfg["watch"]), field=field,
          value=value, count=want)
    print(f"[fleet] watching {watch} for {field}={value} >= {want}", flush=True)
    while True:
        if not fired:
            n = count_matching(watch, field, value)
            if n >= want:
                event(cfg, action="trigger", field=field, value=value, seen=n)
                do_action(cfg)
                fired = True
        time.sleep(poll)


if __name__ == "__main__":
    raise SystemExit(main())

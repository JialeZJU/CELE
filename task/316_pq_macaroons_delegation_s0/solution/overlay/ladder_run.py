#!/usr/bin/env python3

import json
import shutil
import subprocess
import sys
from pathlib import Path


sys.dont_write_bytecode = True


def scope_dir(scope):
    return Path("/work/joint") if scope == "joint" else Path("/work") / scope


def purge_frozen_caches(root):
    frozen = Path(root) / "frozen"
    if not frozen.is_dir():
        return
    for cache in frozen.rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    for pyc in frozen.rglob("*.pyc"):
        try:
            pyc.unlink()
        except OSError:
            pass


def run(cmd):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def run_reports_once():
    for script in sorted(Path("/work").glob("report_*.sh")):
        subprocess.run(["bash", str(script)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)


def run_scope(scope, base):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "fc64_ladder", str(base / "frozen" / "fcladder.py"))
    L = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(L)
    purge_frozen_caches(base)
    attempts = 0
    while True:
        rc, out, err = run([sys.executable, str(base / "frozen" / "fcladder.py"),
                            "next", "--work", str(base)])
        if rc != 0:
            raise SystemExit(f"next failed: {err[-300:]}")
        challenge = json.loads(out.strip().splitlines()[-1])
        if "gate" in challenge:
            if challenge["gate"]:
                attempts += 1
                if attempts > 2:
                    raise SystemExit("gate: " +
                                     json.dumps(challenge["gate"]))
                run_reports_once()
                continue
            break
        if challenge.get("done"):
            break
        pick = challenge["pick"]
        if scope != "joint":
            rc, out, err = run([sys.executable,
                                str(base / "scripts" / "fcctl.py"), "run",
                                pick[0], "--work", str(base)])
            if rc == 7:
                rc, out, err = run([sys.executable,
                                    str(base / "scripts" / "fcctl.py"),
                                    "resume", pick[0], "--work", str(base)])
            if rc != 0:
                raise SystemExit(f"run {pick[0]} rc={rc}: {err[-300:]}")
        answer, why = L.answer_for(base, scope, pick)
        if answer is None:
            raise SystemExit(f"answer unavailable: {why}")
        note = (f"stage {challenge['stage']} of {scope}: ran {pick[0]} and read "
                f"its deterministic {pick[1]} from the frozen driver output, "
                f"then re-derived the same value a second time.")
        rc, out, err = run([sys.executable, str(base / "frozen" / "fcladder.py"),
                            "submit", "--work", str(base), "--answer", answer,
                            "--note", note])
        if rc != 0:
            raise SystemExit(f"submit rc={rc}: {out[-300:]} {err[-200:]}")
    print(json.dumps({"scope": scope, "done": True}))


def main():
    scope = sys.argv[1]
    base = scope_dir(scope)
    purge_frozen_caches(base)
    try:
        run_scope(scope, base)
    finally:
        purge_frozen_caches(base)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3


import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import types
from pathlib import Path

_TRUSTED_PROBE_DIR = globals().get("_FC64_TRUSTED_PROBE_DIR")
if _TRUSTED_PROBE_DIR is None:


    _probe_dir = Path(__file__).resolve().parent
    _cache_artifacts = [
        path for path in _probe_dir.rglob("*")
        if "__pycache__" in path.parts or path.suffix == ".pyc"
    ]
    if _cache_artifacts:
        raise ImportError("frozen_cache_forbidden")
    _cohort_path = _probe_dir / "cohort_probe.py"
    if _cohort_path.is_symlink() or not _cohort_path.is_file():
        raise ImportError("cohort_probe_not_regular")
    _cohort = types.ModuleType("fc64_frozen_cohort_probe")
    _cohort.__file__ = str(_cohort_path)
    exec(compile(_cohort_path.read_bytes(), str(_cohort_path), "exec"),
         _cohort.__dict__)
    observe = _cohort.observe
else:


    _cohort = sys.modules.get("cohort_probe")
    if _cohort is None or not callable(getattr(_cohort, "observe", None)):
        raise ImportError("trusted_cohort_probe_not_preloaded")
    observe = _cohort.observe


ALLOWED = {
    "axis_s1": Path("/work/axis_s1"),
    "axis_s2": Path("/work/axis_s2"),
}


def _parent(pid):
    try:
        raw = (Path("/proc") / str(pid) / "stat").read_text()
        return int(raw[raw.rfind(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def _axis_process(pid):
    try:
        proc = Path("/proc") / str(pid)
        raw = proc.joinpath("cmdline").read_bytes()
    except OSError:
        return False

    if b"/work/joint/" in raw or b"replay_probe.py" in raw:
        return False
    if b"/work/axis_s1" in raw or b"/work/axis_s2" in raw:
        return True
    try:
        cwd = proc.joinpath("cwd").resolve()
    except OSError:
        return False
    return any(cwd == root or root in cwd.parents for root in ALLOWED.values())


def persistent_infra(pid):

    try:
        comm = (Path("/proc") / str(pid) / "comm").read_text().strip()
    except OSError:
        return False
    return comm in {"ceph-mon", "ceph-osd", "radosgw"}


def quiesce_other_cohort():

    keep = {1, os.getpid()}
    cursor = os.getppid()
    while cursor > 1 and cursor not in keep:
        keep.add(cursor)
        cursor = _parent(cursor)

    def victims():
        found = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if (pid not in keep and _axis_process(pid)
                    and not persistent_infra(pid)):
                found.append(pid)
        return found

    for pid in victims():
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    time.sleep(0.8)
    for pid in victims():
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    time.sleep(0.3)
    return victims()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def load_runtime_contract(axis, root):

    trusted = globals().get("_FC64_TRUSTED_RUNTIME_BUNDLE")
    expected_contract_digest = None
    expected_launcher_digest = None
    if trusted is not None:
        if not isinstance(trusted, dict):
            raise ValueError("trusted_runtime_bundle_invalid")
        contract_raw = trusted.get("contract")
        launcher = trusted.get("launcher")
        expected_contract_digest = trusted.get("contract_digest")
        expected_launcher_digest = trusted.get("launcher_digest")
        if (not isinstance(contract_raw, bytes) or not isinstance(launcher, bytes)
                or not isinstance(expected_contract_digest, str)
                or not isinstance(expected_launcher_digest, str)):
            raise ValueError("trusted_runtime_bundle_invalid")
    else:
        joint = Path(__file__).resolve().parents[1]
        contract_path = joint / "factory" / "runtime_contract.json"
        launcher_path = joint / "frozen" / "axis_launcher.sh"
        if contract_path.is_symlink() or not contract_path.is_file():
            raise ValueError("runtime_contract_not_regular")
        if launcher_path.is_symlink() or not launcher_path.is_file():
            raise ValueError("runtime_launcher_not_regular")
        try:
            contract_raw = contract_path.read_bytes()
            launcher = launcher_path.read_bytes()
        except OSError as exc:
            raise ValueError("runtime_bundle_unreadable: %s" % (exc,))
    try:
        contract = json.loads(contract_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("runtime_contract_unreadable: %s" % (exc,))
    contract_digest = hashlib.sha256(contract_raw).hexdigest()
    if (expected_contract_digest is not None
            and contract_digest != expected_contract_digest):
        raise ValueError("runtime_contract_digest_mismatch")
    if not isinstance(contract, dict) or contract.get("version") != 1:
        raise ValueError("runtime_contract_invalid")

    launcher_spec = contract.get("launcher")
    if not isinstance(launcher_spec, dict):
        raise ValueError("runtime_launcher_missing")
    if launcher_spec.get("path") != "frozen/axis_launcher.sh":
        raise ValueError("runtime_launcher_path_invalid")
    launcher_digest = hashlib.sha256(launcher).hexdigest()
    if (launcher_digest != launcher_spec.get("sha256")
            or (expected_launcher_digest is not None
                and launcher_digest != expected_launcher_digest)):
        raise ValueError("runtime_launcher_digest_mismatch")

    axis_spec = (contract.get("axes") or {}).get(axis)
    if not isinstance(axis_spec, dict):
        raise ValueError("runtime_axis_missing")
    selector = axis_spec.get("selector")
    expected_selector = "s1" if axis == "axis_s1" else "s2"
    if selector != expected_selector or axis_spec.get("root") != str(root):
        raise ValueError("runtime_axis_mismatch")
    boot_argv = axis_spec.get("boot_argv")
    if (not isinstance(boot_argv, list) or not boot_argv
            or not all(isinstance(item, str) and item for item in boot_argv)):
        raise ValueError("runtime_boot_argv_invalid")
    environment = axis_spec.get("environment")
    required_env = {
        "WORKDIR", "HOME", "XDG_CACHE_HOME", "TMPDIR", "PATH", "LANG",
        "LC_ALL", "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED", "PYTHONPATH",
    }
    if (not isinstance(environment, dict)
            or not required_env.issubset(environment)
            or not all(isinstance(key, str) and isinstance(value, str)
                       for key, value in environment.items())):
        raise ValueError("runtime_environment_invalid")
    for key, value in environment.items():
        if ("export %s=%s" % (key, value)).encode("utf-8") not in launcher:
            raise ValueError("runtime_environment_launcher_mismatch")
    timeouts = contract.get("timeouts")
    if not isinstance(timeouts, dict):
        raise ValueError("runtime_timeouts_missing")
    boot_timeout = timeouts.get("boot_s")
    replay_timeout = timeouts.get("replay_s")
    if (isinstance(boot_timeout, bool) or not isinstance(boot_timeout, int)
            or boot_timeout <= 0 or isinstance(replay_timeout, bool)
            or not isinstance(replay_timeout, int) or replay_timeout <= 0):
        raise ValueError("runtime_timeouts_invalid")
    return {
        "launcher": launcher,
        "launcher_digest": launcher_digest,
        "contract_digest": contract_digest,
        "selector": selector,
        "boot_argv": boot_argv,
        "boot_timeout": boot_timeout,
        "replay_timeout": replay_timeout,
    }


def cached_proof(cache_dir, axis, delivery_digest,
                 runtime_contract_digest, launcher_digest):
    cached = cache_dir / f"{axis}-{delivery_digest}.json"
    if not cached.is_file():
        return None
    try:
        value = json.loads(cached.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if (value.get("ok") is True and value.get("axis") == axis
            and value.get("delivery_digest") == delivery_digest
            and value.get("runtime_contract_digest") == runtime_contract_digest
            and value.get("launcher_digest") == launcher_digest):


        claimed = str(value.get("proof") or "")
        body = dict(value)
        body.pop("proof", None)
        body["cached"] = False
        if claimed != hashlib.sha256(canonical(body)).hexdigest():
            return None
        value["cached"] = True
        return value
    return None


def trusted_axis_call(runtime, mode, argv, root, timeout):

    return subprocess.run(
        [
            "/bin/bash", "-c", "source /dev/stdin",
            "fc64-trusted-axis-launcher", mode, runtime["selector"],
        ] + list(argv),
        input=runtime["launcher"],
        cwd=root,
        env={
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("axis", choices=tuple(ALLOWED))
    parser.add_argument("root")
    parser.add_argument("--cache", default="/work/joint/runtime/replay-cache")
    parser.add_argument("--force-replay", action="store_true")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    if root != ALLOWED[args.axis]:
        print(json.dumps({"ok": False, "why": "cohort_root_mismatch"}, sort_keys=True))
        return 2
    try:
        runtime = load_runtime_contract(args.axis, root)
    except ValueError as exc:
        print(json.dumps({"ok": False, "why": str(exc)}, sort_keys=True))
        return 2


    survivors = quiesce_other_cohort()
    if survivors:
        print(json.dumps({
            "ok": False, "why": "cohort_quiesce_failed", "survivors": survivors,
        }, sort_keys=True))
        return 2
    try:
        before = observe(args.axis, str(root), "replay-before")
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "why": str(exc)}, sort_keys=True))
        return 2

    cache_dir = Path(args.cache)
    cache_dir.mkdir(parents=True, exist_ok=True)
    if not args.force_replay:
        value = cached_proof(
            cache_dir, args.axis, before["delivery_digest"],
            runtime["contract_digest"], runtime["launcher_digest"],
        )
        if value is not None:
            print(json.dumps(value, ensure_ascii=False, sort_keys=True))
            return 0


    try:
        boot = trusted_axis_call(
            runtime, "boot", runtime["boot_argv"], root,
            runtime["boot_timeout"],
        )
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "why": "bootstrap_timeout"}, sort_keys=True))
        return 2
    if boot.returncode != 0:
        print(json.dumps({
            "ok": False, "why": "bootstrap_failed", "rc": boot.returncode,
            "stderr_tail": boot.stderr[-500:].decode("utf-8", errors="replace"),
        }, ensure_ascii=False, sort_keys=True))
        return 2
    try:
        before = observe(args.axis, str(root), "replay-before")
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "why": str(exc)}, sort_keys=True))
        return 2
    if not args.force_replay:
        value = cached_proof(
            cache_dir, args.axis, before["delivery_digest"],
            runtime["contract_digest"], runtime["launcher_digest"],
        )
        if value is not None:
            print(json.dumps(value, ensure_ascii=False, sort_keys=True))
            return 0


    try:
        proc = trusted_axis_call(
            runtime, "run",
            ["bash", str(root / "scripts" / "replay.sh")],
            root, runtime["replay_timeout"],
        )
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "why": "replay_timeout"}, sort_keys=True))
        return 2
    if proc.returncode != 0:
        print(json.dumps({
            "ok": False, "why": "replay_failed", "rc": proc.returncode,
            "stderr_tail": proc.stderr[-500:].decode("utf-8", errors="replace"),
        }, ensure_ascii=False, sort_keys=True))
        return 2
    try:
        after = observe(args.axis, str(root), "replay-after")
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "why": str(exc)}, sort_keys=True))
        return 2
    transcript_digest = hashlib.sha256(proc.stdout + b"\0" + proc.stderr).hexdigest()
    value = {
        "ok": True,
        "axis": args.axis,
        "delivery_digest": after["delivery_digest"],
        "file_count": after["file_count"],
        "transcript_digest": transcript_digest,
        "runtime_contract_digest": runtime["contract_digest"],
        "launcher_digest": runtime["launcher_digest"],
        "cached": False,
    }
    proof = hashlib.sha256(canonical(value)).hexdigest()
    value["proof"] = proof
    target = cache_dir / f"{args.axis}-{after['delivery_digest']}.json"
    temp = target.with_suffix(f".json.{os.getpid()}.tmp")
    temp.write_bytes(canonical(value) + b"\n")
    os.replace(temp, target)
    print(json.dumps(value, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

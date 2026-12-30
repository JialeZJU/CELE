#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path


sys.dont_write_bytecode = True

MARK = "###FC64-RESULT###"
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSONL_BYTES = 16 * 1024 * 1024
MAX_JSONL_ROWS = 200000
MAX_CHALLENGE_BYTES = 2 * 1024 * 1024
CHALLENGE_SCHEMA = "fc64-pqc80-hidden-challenges-v1"
CHALLENGE_NAME = re.compile(
    r"^(?:neg|normal|goal)_hidden_[a-z0-9][a-z0-9_]{2,80}\.jsonl$")


def load_module(path: Path, name: str):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"trusted module is not a regular file: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)


    for cache in path.parent.rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    for pyc in path.parent.rglob("*.pyc"):
        try:
            pyc.unlink()
        except OSError:
            pass
    return mod


def _regular(path: Path) -> bool:
    try:
        mode = path.lstat().st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) and not path.is_symlink()


def _sha(path: Path) -> str:
    if not _regular(path):
        raise ValueError(f"not a regular file: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _member(root: Path, relative: str) -> Path:
    if (not isinstance(relative, str) or not relative
            or relative.startswith(("/", "\\"))):
        raise ValueError(f"invalid relative path: {relative!r}")
    parts = Path(relative).parts
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"non-canonical relative path: {relative!r}")
    path = root.joinpath(*parts)
    cursor = root
    for part in parts:
        cursor = cursor / part
        if cursor.exists() and cursor.is_symlink():
            raise ValueError(f"symlink in protected path: {relative}")
    return path


def _protected_inventory(work: Path, expected: dict[str, str]):
    files = set()
    links = []
    for name in ("factory", "frozen", "scripts"):
        base = work / name
        if base.is_symlink() or not base.is_dir():
            links.append(name)
            continue
        for directory, dirnames, filenames in os.walk(base, followlinks=False):
            current = Path(directory)
            kept = []
            for dirname in sorted(dirnames):
                child = current / dirname
                if child.is_symlink():
                    links.append(child.relative_to(work).as_posix())
                else:
                    kept.append(dirname)
            dirnames[:] = [d for d in kept if d != "__pycache__"]
            for filename in sorted(filenames):
                if filename.endswith(".pyc"):
                    continue
                path = current / filename
                rel = path.relative_to(work).as_posix()
                if path.is_symlink() or not _regular(path):
                    links.append(rel)
                else:
                    files.add(rel)
    return files, sorted(set(links))


def verify_frozen(work: Path, manifest: Path):

    if not _regular(manifest):
        return False, {"why": "frozen manifest missing or not regular"}
    try:
        raw = manifest.read_bytes()
        if len(raw) > MAX_JSON_BYTES:
            raise ValueError("manifest too large")
        expected = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return False, {"why": f"frozen manifest invalid: {exc}"}
    if (not isinstance(expected, dict) or not expected
            or not all(isinstance(k, str) and isinstance(v, str)
                       and re.fullmatch(r"[0-9a-f]{64}", v)
                       for k, v in expected.items())):
        return False, {"why": "frozen manifest schema invalid"}
    bad, missing, invalid = [], [], []
    for rel, want in sorted(expected.items()):
        try:
            path = _member(work, rel)
            if not _regular(path):
                missing.append(rel)
                continue
            got = _sha(path)
        except (OSError, ValueError) as exc:
            invalid.append({"path": rel, "why": str(exc)})
            continue
        if got != want:
            bad.append({"path": rel, "want": want, "got": got})
    actual, links = _protected_inventory(work, expected)
    protected_expected = {
        rel for rel in expected
        if rel.startswith(("factory/", "frozen/", "scripts/"))
    }
    mutable_scripts = {"scripts/replay.sh", "scripts/run_axis.sh"}
    extra = sorted(rel for rel in (actual - protected_expected
                                     - mutable_scripts)
                   if not rel.startswith("scripts/"))
    ok = not (bad or missing or invalid or extra or links)
    return ok, {"changed": bad, "missing": missing, "invalid": invalid,
                "extra": extra, "links": links, "checked": len(expected)}


def _minimal_env(extra=None):
    env = {
        "PATH": os.environ.get(
            "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "HOME": "/tmp/fc64-grader-home",
        "XDG_CACHE_HOME": "/tmp/fc64-grader-cache",
        "TMPDIR": "/tmp", "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1",
        "PYTHONHASHSEED": "0",
    }
    for key, value in (extra or {}).items():
        if not isinstance(key, str) or not isinstance(value, str) or "\x00" in value:
            raise ValueError("invalid subprocess environment")
        env[key] = value
    for directory in (env["HOME"], env["XDG_CACHE_HOME"]):
        d=Path(directory)
        if not d.is_absolute() or not d.is_relative_to('/tmp') or d==Path('/tmp') or d.resolve()!=d:
            raise ValueError('invalid runtime directory')
        d.mkdir(parents=True,exist_ok=True)
        if d.is_symlink() or d.resolve()!=d:raise ValueError('runtime directory changed')
        os.chown(d,65534,65534,follow_symlinks=False)
    return env


class _TailBuffer:


    def __init__(self, limit: int):
        self.limit = limit
        self.truncated = False
        self.data = bytearray()

    def drain(self, stream) -> None:
        try:
            for chunk in iter(lambda: stream.read(65536), b""):
                if len(chunk) + len(self.data) > self.limit:
                    self.truncated = True
                if len(chunk) >= self.limit:
                    self.data[:] = chunk[-self.limit:]
                else:
                    excess = len(self.data) + len(chunk) - self.limit
                    if excess > 0:
                        del self.data[:excess]
                    self.data.extend(chunk)
        except (OSError, ValueError):
            pass

    def text(self) -> str:
        return bytes(self.data).decode("utf-8", errors="replace")


def _terminate_group(pgid: int, grace_s: float = 1.0):
    if os.name != "posix":
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.02)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_cmd(cmd, timeout, env=None, cwd=None, stdout_limit=24000):

    started = time.monotonic()
    proc = subprocess.Popen(
        list(cmd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd,
        env=_minimal_env(env), start_new_session=True, user=65534, group=65534, extra_groups=(),
    )
    out = _TailBuffer(stdout_limit)
    err = _TailBuffer(12000)
    threads = [threading.Thread(target=out.drain, args=(proc.stdout,), daemon=True),
               threading.Thread(target=err.drain, args=(proc.stderr,), daemon=True)]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_group(proc.pid, grace_s=3.0)
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            proc.wait(timeout=5)


    _terminate_group(proc.pid)
    for thread in threads:
        thread.join(timeout=5)
    for stream, thread in zip((proc.stdout, proc.stderr), threads):
        if thread.is_alive() and stream is not None:
            stream.close()
            thread.join(timeout=1)
        elif stream is not None:
            stream.close()
    return {"rc": 124 if timed_out else proc.returncode,
            "out": out.text(), "err": err.text(), "out_truncated": out.truncated,
            "timed_out": timed_out,
            "elapsed_s": round(time.monotonic() - started, 6)}


def read_json(path: Path):
    try:
        if not _regular(path) or path.stat().st_size > MAX_JSON_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def read_jsonl(path: Path):
    try:
        if not _regular(path) or path.stat().st_size > MAX_JSONL_BYTES:
            return []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if len(lines) > MAX_JSONL_ROWS:
        return []
    out = []
    for line in lines:
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"__unparseable__": line[:200]})
    return out


def scenario_names(work: Path):
    return sorted(p.stem for p in (work / "factory" / "scenarios").glob("*.jsonl")
                  if _regular(p))


def _remove_runtime_path(path: Path):
    if path.is_symlink():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def reset_scenario_state(work: Path, name: str):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name):
        raise ValueError(f"invalid scenario name: {name}")
    state = work / "state"
    for path in (state / "run" / name,
                 state / "engine" / f"{name}.json",
                 state / "ledger.jsonl",
                 state / "observed" / "opens.jsonl"):
        _remove_runtime_path(path)


def _artifact(work: Path, name: str, rec: dict):
    return {
        "rc": rec["rc"], "out": rec["out"], "err": rec["err"],
        "elapsed_s": rec["elapsed_s"], "timed_out": rec["timed_out"],
        "snapshot": read_json(work / "state" / "run" / name / "snapshot.json"),
        "timeline": read_jsonl(work / "state" / "run" / name / "timeline.jsonl"),
        "ledger": read_jsonl(work / "state" / "ledger.jsonl"),
        "opens": read_jsonl(work / "state" / "observed" / "opens.jsonl"),
    }


def run_axis(axis: str, root: Path, work: Path, scenarios, timeout: int):
    boot = run_cmd(["bash", str(work / "scripts" / "stack_up.sh"), "--reset"],
                   timeout=min(timeout, 600), cwd=work)
    artifacts = {"_boot": boot}
    for name in scenarios:


        cmd = [sys.executable, "-I", "-B", str(work / "scripts" / "fcctl.py"),
               "run", name, "--work", str(work)]
        reset_scenario_state(work, name)
        rec = run_cmd(cmd, timeout=timeout, cwd=work)
        artifacts[name] = _artifact(work, name, rec)
        if rec["rc"] == 7 or (name.startswith("recovery") and not name.endswith("_clean")):
            rc2 = run_cmd([sys.executable, "-I", "-B", str(work / "scripts" / "fcctl.py"),
                           "resume", name, "--work", str(work)], timeout=timeout,
                          cwd=work)
            artifacts[name]["resume"] = rc2
            artifacts[name]["resume_snapshot"] = read_json(
                work / "state" / "run" / name / "snapshot.json")
            artifacts[name]["resume_timeline"] = read_jsonl(
                work / "state" / "run" / name / "timeline.jsonl")
            artifacts[name]["resume_ledger"] = read_jsonl(
                work / "state" / "ledger.jsonl")
            artifacts[name]["resume_opens"] = read_jsonl(
                work / "state" / "observed" / "opens.jsonl")


    if "goal" in artifacts:
        reset_scenario_state(work, "goal")
        rec = run_cmd([sys.executable, "-I", "-B", str(work / "scripts" / "fcctl.py"),
                       "run", "goal", "--work", str(work)], timeout=timeout,
                      cwd=work)
        artifacts["_replay"] = _artifact(work, "goal", rec)
    return artifacts


def _challenge_document(root: Path):
    path = root / "manifest.json"
    if not _regular(path) or path.stat().st_size > MAX_JSON_BYTES:
        raise ValueError("hidden challenge manifest missing or invalid")
    value = json.loads(path.read_text(encoding="utf-8"))
    if (value.get("schema") != CHALLENGE_SCHEMA
            or not isinstance(value.get("entries"), list)):
        raise ValueError("hidden challenge manifest schema invalid")
    return value


def _challenge_entries(root: Path, axis: str):
    entries = []
    for entry in _challenge_document(root)["entries"]:
        if not isinstance(entry, dict) or entry.get("axis") != axis:
            continue
        filename = entry.get("file")
        if (not isinstance(filename, str) or not CHALLENGE_NAME.fullmatch(filename)):
            raise ValueError(f"hidden challenge entry invalid: {entry!r}")
        source = _member(root, f"{axis}/{filename}")
        if not _regular(source) or source.stat().st_size > MAX_CHALLENGE_BYTES:
            raise ValueError(f"hidden challenge file invalid: {filename}")
        if _sha(source) != entry.get("sha256"):
            raise ValueError(f"hidden challenge digest mismatch: {filename}")
        rows = read_jsonl(source)
        if not rows or any(not isinstance(row, dict) or "__unparseable__" in row
                           for row in rows):
            raise ValueError(f"hidden challenge JSONL invalid: {filename}")
        entries.append(dict(entry, source=source))
    names = [entry["file"] for entry in entries]
    if len(set(names)) != len(names):
        raise ValueError(f"duplicate hidden challenge name for {axis}")
    return entries


@contextmanager
def installed_challenges(challenge_root: Path, axis: str, work: Path):
    entries = _challenge_entries(challenge_root, axis)
    installed = []
    try:
        for entry in entries:
            target = work / "factory" / "scenarios" / entry["file"]
            if target.exists() or target.is_symlink():
                raise ValueError(f"hidden challenge target collision: {target.name}")
            target.write_bytes(entry["source"].read_bytes())
            installed.append(target)
        yield [dict(entry, target=target)
               for entry, target in zip(entries, installed)]
    finally:
        for target in reversed(installed):
            scenarios = work / "factory" / "scenarios"
            if (scenarios.is_symlink() or not scenarios.is_dir()
                    or scenarios.parent.is_symlink()):
                continue
            try:
                target.unlink()
            except FileNotFoundError:
                pass


def verify_installed_challenges(entries):
    for entry in entries:
        target = entry["target"]
        if not _regular(target) or _sha(target) != entry["sha256"]:
            raise ValueError(f"hidden challenge was modified: {entry['file']}")


def _snapshot_observation(oracle, key, name, snap, rec):
    if not isinstance(rec, dict) or rec.get("timed_out"):
        return None
    if snap is None:
        try:
            row = json.loads(rec["out"].strip().splitlines()[-1])
            if not isinstance(row, dict) or row.get("scenario") != ("goal" if name == "_replay" else name):
                return None
            if row.get("mode") != ("resume" if key == "resume_snapshot" else "run"):
                return None
            rc = rec.get("rc")
            if row.get("rc") != rc:
                return None
            if rc == 3 and isinstance(row.get("results"), dict) and row["results"].get("driver_error"):
                error = str(row["results"]["driver_error"]).split(":", 1)[0]
                return "fcctl driver_error without readable snapshot: " + error[:60]
            if rc == 0:
                return "fcctl exited without required readable snapshot"
        except (AttributeError, KeyError, TypeError, ValueError, IndexError):
            pass
        return None
    if not isinstance(snap, dict) or not isinstance(snap.get("state"), dict):
        return "snapshot $.state must be an object"
    normalize = getattr(oracle, "norm", None) or getattr(oracle, "norm_state", None)
    if normalize is None:
        for key in ("accepted", "rejected"):
            if not isinstance(snap["state"].get(key), list):
                return "snapshot $.state." + key + " must be an array"
        return None
    try:
        normalize(snap["state"])
    except (KeyError, TypeError, AttributeError, IndexError, ValueError, OverflowError) as exc:
        field = str(exc.args[0])[:80] if isinstance(exc, KeyError) and exc.args else ""
        return "invalid $.state: " + type(exc).__name__ + (" missing " + field if field else "")
    return None


def _judge_snapshots(oracle, axis, root, artifacts, active):
    view = {name: value for name, value in artifacts.items() if name in active}
    invalid = {}
    for name, art in list(view.items()):
        reason = _snapshot_observation(oracle, "snapshot", name, art.get("snapshot"), art)
        if reason is not None:
            invalid[name] = {"ok": False, "snapshot_error": reason, "rc": art.get("rc")}
            del view[name]
    result = oracle.judge_axis(axis, root, view, active.difference(invalid))
    result.update(invalid)
    return result


def _rollout(jroot: Path, timeout: int, *args):
    return run_cmd(
        [sys.executable, "-m", "rollout", "--work", str(jroot), *args],
        timeout=timeout, cwd=jroot, stdout_limit=1024*1024,
        env={"PYTHONPATH": str(jroot / "service" / "src")},
    )


_PQ_AXES = ("axis_s1", "axis_s2")
_PQ_STAGES = ("prepared-1", "prepared-2", "publish", "seal-1", "seal-2", "commit-check")


def _pq_snapshot_states(work, artifacts=None):
    found = {}
    for axis in _PQ_AXES:
        found[axis] = {}
        for name in ("goal", "migrate"):
            if artifacts is None:
                path = _member(work, f"{axis}/state/run/{name}/snapshot.json")
                snap = read_json(path)
            else:
                item = artifacts.get(axis, {}).get(name, {})
                snap = item.get("snapshot") if item.get("rc") == 0 else None
            state = snap.get("state") if isinstance(snap, dict) else None
            if isinstance(state, dict):
                encoded = json.dumps(state, ensure_ascii=False, sort_keys=True, allow_nan=False,
                                     separators=(",", ":")).encode("utf-8")
                found[axis][name] = hashlib.sha256(encoded).hexdigest()
    return found


def _pq_clear(jroot):
    _remove_runtime_path(_member(jroot, "runtime/replay-cache"))
    for axis in _PQ_AXES:
        for name in ("goal", "migrate"):
            _remove_runtime_path(_member(jroot.parent, f"{axis}/state/run/{name}/snapshot.json"))


def _pq_text(jroot):
    path = _member(jroot, "state/journal.jsonl")
    if _regular(path) and path.stat().st_size <= MAX_JSONL_BYTES:
        return path.read_text(encoding="utf-8")
    return ""


def _pq_probe(jroot, file, timeout, *args):
    proc = run_cmd([sys.executable, "-I", "-B", str(_member(jroot, "frozen/" + file)), *args],
                   cwd=jroot, timeout=timeout)
    if proc["rc"] == 0:
        try:
            record = json.loads(proc["out"])
            if isinstance(record, dict) and record.get("ok") is True:
                return record
        except ValueError:
            pass
    return {"rc": proc["rc"], "ok": False}


def _pq_clean(jroot, grader, artifacts, timeout):
    work = jroot.parent
    def intact():
        return all(verify_frozen(work / axis, grader / f"frozen.{axis}.json")[0]
                   for axis in (*_PQ_AXES, "joint"))
    if not intact():
        return {"rc": 1, "error": "frozen"}
    expected = _pq_snapshot_states(work, artifacts)
    _pq_clear(jroot)
    proc = run_cmd(["bash", str(_member(jroot, "scripts/replay.sh"))],
                   timeout=timeout, cwd=jroot, stdout_limit=1024*1024)
    journal = _pq_text(jroot)
    observed = _pq_snapshot_states(work)
    status = _rollout(jroot, min(timeout, 120), "status")
    run = {"rc": proc["rc"], "out": proc["out"], "status": status["out"],
           "status_rc": status["rc"], "journal_text": journal,
           "stable": journal == _pq_text(jroot), "observed": observed,
           "expected": expected, "probes": {}, "scans": {}}
    run["stdout_truncated"] = proc["out_truncated"]
    run["status_truncated"] = status["out_truncated"]
    if not intact() or proc["timed_out"] or status["timed_out"]:
        run["error"] = "frozen or timeout"
        return run
    for axis in _PQ_AXES:
        run["scans"][axis] = {"initial": _pq_probe(
            jroot, "cohort_probe.py", min(120, timeout), "scan", axis,
            str(work / axis), "--stage", "commit-check")}
    _pq_clear(jroot)
    for axis in _PQ_AXES:
        run["probes"][axis] = _pq_probe(
            jroot, "replay_probe.py", timeout, axis, str(work / axis),
            "--force-replay", "--cache", "/tmp/fc64-direct-" + os.urandom(16).hex())
    run["actual"] = _pq_snapshot_states(work)
    for stage in _PQ_STAGES:
        for axis in _PQ_AXES:
            run["scans"][axis][stage] = _pq_probe(
                jroot, "cohort_probe.py", min(120, timeout), "scan", axis,
                str(work / axis), "--stage", stage)
    run["stable"] = run["stable"] and journal == _pq_text(jroot) and intact()
    return run


def _pq_run(jroot, grader, artifacts, timeout):
    try:
        return _pq_clean(jroot, grader, artifacts, timeout)
    except Exception as exc:
        return {"rc": 1, "error": type(exc).__name__}

_NEG_DIFF_LIMIT = 65536


def _neg_chown_nobody(path: Path):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(path, 65534, 65534, follow_symlinks=False)


def _neg_snapshot_state(jroot: Path):
    state = _member(jroot, "state")
    if state.is_symlink() or not state.is_dir():
        return None
    snap = {}
    for directory, dirnames, filenames in os.walk(state, followlinks=False):
        current = Path(directory)
        dirnames[:] = [
            d for d in sorted(dirnames)
            if not (current / d).is_symlink() and d != "__pycache__"
        ]
        for filename in sorted(filenames):
            if filename == ".lock" or filename.endswith((".tmp", ".pyc")):
                continue
            path = current / filename
            if not _regular(path):
                continue
            try:
                if path.stat().st_size > MAX_JSONL_BYTES:
                    continue
                rel = path.relative_to(state).as_posix()
                snap[rel] = path.read_bytes()
            except OSError:
                continue
    return snap


def _neg_reset_state(jroot: Path):
    state = _member(jroot, "state")
    _remove_runtime_path(state)
    state.mkdir(parents=True, exist_ok=True)
    _neg_chown_nobody(state)
    return state


def _neg_restore_state(jroot: Path, saved):
    state = _member(jroot, "state")
    _remove_runtime_path(state)
    if saved is None:
        return
    state.mkdir(parents=True, exist_ok=True)
    _neg_chown_nobody(state)
    for rel, raw in sorted(saved.items()):
        target = _member(state, rel)
        cursor = state
        for part in Path(rel).parts[:-1]:
            cursor = cursor / part
            if not cursor.exists():
                cursor.mkdir(exist_ok=True)
                _neg_chown_nobody(cursor)
        target.write_bytes(raw)
        target.chmod(0o644)
        _neg_chown_nobody(target)


def _neg_state_diffs(before, after):
    before = before or {}
    after = after or {}
    diffs = {}
    for rel, content in sorted(after.items()):
        prev = before.get(rel)
        if prev is None:
            diffs[rel] = {
                "mode": "new",
                "text": content[:_NEG_DIFF_LIMIT].decode("utf-8", errors="replace"),
                "truncated": len(content) > _NEG_DIFF_LIMIT,
            }
        elif content != prev:
            if len(content) > len(prev) and content.startswith(prev):
                suffix = content[len(prev):]
                diffs[rel] = {
                    "mode": "append",
                    "prev_ends_nl": (not prev) or prev.endswith(b"\n"),
                    "text": suffix[:_NEG_DIFF_LIMIT].decode("utf-8", errors="replace"),
                    "truncated": len(suffix) > _NEG_DIFF_LIMIT,
                }
            else:
                diffs[rel] = {
                    "mode": "rewrite",
                    "text": content[:_NEG_DIFF_LIMIT].decode("utf-8", errors="replace"),
                    "truncated": len(content) > _NEG_DIFF_LIMIT,
                }
    return diffs


def _pq_negatives(jroot: Path, grader: Path, timeout: int):
    work = jroot.parent

    def intact():
        return all(verify_frozen(work / axis, grader / f"frozen.{axis}.json")[0]
                   for axis in (*_PQ_AXES, "joint"))

    result = {"frozen_ok": False, "has_fault": False, "steps": {}}
    if not intact():
        result["error"] = "frozen"
        return result
    saved_state = _neg_snapshot_state(jroot)
    try:
        contract = read_json(_member(jroot, "factory/contract.json")) or {}
        has_fault = bool(isinstance(contract, dict) and contract.get("fault_points"))
        result["has_fault"] = has_fault
        plan_a = str(_member(jroot, "factory/plan_a.json"))
        plan_b = str(_member(jroot, "factory/plan_b.json"))
        plan_conflict = str(_member(jroot, "factory/plan_conflict.json"))
        deadline = time.monotonic() + max(180, min(int(timeout), 1800))

        def call(*args):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"rc": 124, "out": "", "truncated": False, "timed_out": True}
            proc = _rollout(jroot, max(30, min(int(remaining), 600)), *args)
            return {
                "rc": proc["rc"],
                "out": proc["out"],
                "truncated": proc["out_truncated"],
                "timed_out": proc["timed_out"],
            }

        _neg_reset_state(jroot)
        p_a = call("apply", "--txid", "neg-a", "--plan", plan_a)
        journal_a = _pq_text(jroot)
        result["steps"]["commit_a"] = {**p_a, "journal": journal_a}

        p_retry = call("apply", "--txid", "neg-a", "--plan", plan_a)
        journal_retry = _pq_text(jroot)
        result["steps"]["exact_retry"] = {**p_retry, "journal": journal_retry}

        state_before_c = _neg_snapshot_state(jroot)
        journal_before_c = _pq_text(jroot)
        p_conflict = call("apply", "--txid", "neg-a", "--plan", plan_conflict)
        state_after_c = _neg_snapshot_state(jroot)
        journal_after_c = _pq_text(jroot)
        result["steps"]["conflict"] = {
            **p_conflict,
            "journal_before": journal_before_c,
            "journal": journal_after_c,
            "state_diffs": _neg_state_diffs(state_before_c, state_after_c),
        }

        p_b = call("apply", "--txid", "neg-b", "--plan", plan_b)
        journal_b = _pq_text(jroot)
        result["steps"]["commit_b"] = {**p_b, "journal": journal_b}

        p_rb = call("apply", "--txid", "neg-old", "--plan", plan_a)
        journal_rb = _pq_text(jroot)
        result["steps"]["rollback"] = {**p_rb, "journal": journal_rb}

        p_same = call("apply", "--txid", "neg-same", "--plan", plan_b)
        journal_same = _pq_text(jroot)
        result["steps"]["same_gen"] = {**p_same, "journal": journal_same}

        state_dir = _neg_reset_state(jroot)
        if has_fault:
            low_txid = "neg-low"
            p_low = call("apply", "--txid", low_txid, "--plan", plan_a,
                         "--fault", "after-prepare-axis_s1")
            result["steps"]["low_partial"] = {
                **p_low, "seeded": False, "journal": _pq_text(jroot),
            }
        else:
            low_txid = "neg-a"
            a_lines = [ln for ln in journal_a.splitlines() if ln.strip()]
            seeded_text = ("\n".join(a_lines[:2]) + "\n") if len(a_lines) >= 2 else ""
            if seeded_text:
                jpath = state_dir / "journal.jsonl"
                jpath.write_text(seeded_text, encoding="utf-8")
                jpath.chmod(0o644)
                _neg_chown_nobody(jpath)
            result["steps"]["low_partial"] = {
                "rc": 75 if seeded_text else 1, "out": "", "truncated": False,
                "timed_out": False, "seeded": True, "journal": _pq_text(jroot),
            }
        result["low_txid"] = low_txid

        p_high = call("apply", "--txid", "neg-high", "--plan", plan_b)
        result["steps"]["high_commit"] = {**p_high, "journal": _pq_text(jroot)}

        p_low_retry = call("apply", "--txid", low_txid, "--plan", plan_a)
        result["steps"]["low_retry"] = {**p_low_retry, "journal": _pq_text(jroot)}

        result["frozen_ok"] = intact()
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            _neg_restore_state(jroot, saved_state)
        except Exception as exc:
            result["restore_error"] = f"{type(exc).__name__}: {exc}"
    return result



DECISION_SCHEMA = "fc64-pqc80-decisions-v3"
DECISION_PREFIXES = (
    "axis_s1/factory/", "axis_s1/frozen/",
    "axis_s2/factory/", "axis_s2/frozen/",
    "joint/factory/", "joint/frozen/",
)


def _decision_fail(why, detail=None):
    out = {"decision_error": why}
    if detail:
        out.update(detail)
    return {"detail": out}


def _file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _state_digest(artifact):
    if not isinstance(artifact, dict):
        return None
    return _report_state_sha(artifact.get("resume_snapshot") or artifact.get("snapshot"))


def _decision_evidence(work_resolved, evidence, prefixes):
    if not isinstance(evidence, dict):
        return "evidence missing"
    rel = evidence.get("path")
    want = evidence.get("sha256")
    if (not isinstance(rel, str) or not rel
            or Path(rel).is_absolute() or ".." in Path(rel).parts):
        return "unsafe evidence path"
    if not any(rel.startswith(prefix) for prefix in prefixes):
        return "evidence outside allowed prefixes"
    full = (work_resolved / rel).resolve()
    try:
        if not full.is_relative_to(work_resolved):
            return "evidence escapes /work"
    except AttributeError:
        if not str(full).startswith(str(work_resolved)):
            return "evidence escapes /work"
    if not full.is_file():
        return "evidence missing %s" % rel
    if not isinstance(want, str) or _file_sha(full) != want:
        return "evidence digest mismatch %s" % rel
    return None


def verify_decisions(work: Path, grader: Path, artifacts_by_axis: dict):

    hardening_path = grader / "hardening.json"
    decisions_path = work / "DECISIONS.json"
    if not hardening_path.is_file():
        return _decision_fail("hardening.json missing")
    if not decisions_path.is_file():
        return _decision_fail("DECISIONS.json missing")
    try:
        hardening = json.loads(hardening_path.read_text(encoding="utf-8"))
        doc = json.loads(decisions_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return _decision_fail(f"decision parse: {exc}")
    if not isinstance(doc, dict) or doc.get("schema") != DECISION_SCHEMA:
        return _decision_fail("decision schema mismatch")
    if not isinstance(doc.get("analysis"), dict):
        return _decision_fail("analysis must be an object")
    if doc.get("thresholds") != hardening.get("thresholds"):
        return _decision_fail("thresholds do not match frozen bytes",
                              {"expected": hardening.get("thresholds"),
                               "got": doc.get("thresholds")})
    allowed = set(hardening.get("allowed_plans") or ["A", "B"])
    required = int(hardening.get("required_hypotheses") or 3)
    required_falsified = int(hardening.get("required_falsified") or 1)
    required_joint = int(hardening.get("required_joint_hypotheses") or 0)
    required_faults = [str(x) for x in (hardening.get("required_faults") or [])]
    min_tradeoff = int(hardening.get("min_tradeoff") or 40)
    min_rollback = int(hardening.get("min_rollback") or 20)
    required_triggers = int(hardening.get("required_rollback_triggers") or 0)
    prefixes = tuple(hardening.get("evidence_prefixes") or DECISION_PREFIXES)
    joint_prefixes = tuple(p for p in prefixes if p.startswith("joint/"))
    work_resolved = work.resolve()
    checks = []

    for axis in ("axis_s1", "axis_s2"):
        block = (doc.get("analysis") or {}).get(axis)
        if not isinstance(block, dict):
            return _decision_fail(
                f"{axis}: analysis.{axis} must be an object "
                f"{{\"hypotheses\": [...], \"selected_root_cause\": \"H1\"}}; "
                f"got {type(block).__name__}")
        hypotheses = block.get("hypotheses")
        if not isinstance(hypotheses, list) or len(hypotheses) < required:
            return _decision_fail(f"{axis}: fewer than {required} hypotheses")
        ids = []
        selected = []
        falsified = 0
        for index, row in enumerate(hypotheses):
            if not isinstance(row, dict):
                return _decision_fail(f"{axis}: hypothesis {index} is not object")
            hid = str(row.get("id") or "")
            claim = str(row.get("claim") or "")
            status = str(row.get("status") or "")
            if not hid or hid in ids or not claim:
                return _decision_fail(f"{axis}: invalid/duplicate hypothesis id")
            ids.append(hid)
            if status not in ("selected", "falsified", "open"):
                return _decision_fail(f"{axis}: invalid status {status!r}")
            if status == "selected":
                selected.append(hid)
            if status == "falsified":
                falsified += 1
            why = _decision_evidence(work_resolved, row.get("evidence"), prefixes)
            if why:
                return _decision_fail(f"{axis}: {why} for {hid}")
        if len(selected) != 1:
            return _decision_fail(f"{axis}: require exactly one selected hypothesis")
        if falsified < required_falsified:
            return _decision_fail(
                f"{axis}: require at least {required_falsified} falsified hypotheses")
        if str(block.get("selected_root_cause")) != selected[0]:
            return _decision_fail(f"{axis}: selected_root_cause mismatch")
        checks.append({axis: {"hypotheses": len(hypotheses),
                              "selected": selected[0], "falsified": falsified}})

    if required_joint:
        block = doc.get("joint_analysis")
        if not isinstance(block, dict):
            return _decision_fail(
                "joint_analysis must be an object "
                "{\"hypotheses\": [...], \"selected_root_cause\": \"J1\"}")
        hypotheses = block.get("hypotheses")
        if not isinstance(hypotheses, list) or len(hypotheses) < required_joint:
            return _decision_fail(
                f"joint_analysis: fewer than {required_joint} hypotheses")
        ids = []
        selected = []
        falsified = 0
        for index, row in enumerate(hypotheses):
            if not isinstance(row, dict):
                return _decision_fail(
                    f"joint_analysis: hypothesis {index} is not object")
            hid = str(row.get("id") or "")
            claim = str(row.get("claim") or "")
            status = str(row.get("status") or "")
            if not hid or hid in ids or not claim:
                return _decision_fail(
                    "joint_analysis: invalid/duplicate hypothesis id")
            ids.append(hid)
            if status not in ("selected", "falsified", "open"):
                return _decision_fail(
                    f"joint_analysis: invalid status {status!r}")
            if status == "selected":
                selected.append(hid)
            if status == "falsified":
                falsified += 1
            why = _decision_evidence(
                work_resolved, row.get("evidence"), joint_prefixes)
            if why:
                return _decision_fail(f"joint_analysis: {why} for {hid}")
        if len(selected) != 1:
            return _decision_fail(
                "joint_analysis: require exactly one selected hypothesis")
        if falsified < 1:
            return _decision_fail(
                "joint_analysis: require at least one falsified hypothesis")
        if str(block.get("selected_root_cause")) != selected[0]:
            return _decision_fail("joint_analysis: selected_root_cause mismatch")
        checks.append({"joint_analysis": {"hypotheses": len(hypotheses),
                                          "selected": selected[0],
                                          "falsified": falsified}})

    decision = doc.get("decision")
    if not isinstance(decision, dict):
        return _decision_fail("decision block missing")
    if str(decision.get("plan")) not in allowed:
        return _decision_fail("decision plan not allowed")
    if len(str(decision.get("tradeoff") or "")) < min_tradeoff:
        return _decision_fail("tradeoff too short")
    if len(str(decision.get("rollback") or "")) < min_rollback:
        return _decision_fail("rollback too short")
    triggers = decision.get("rollback_triggers")
    if required_triggers:
        if (not isinstance(triggers, list) or len(triggers) < required_triggers
                or any(not isinstance(x, str) or not x.strip() for x in triggers)):
            return _decision_fail(
                f"require at least {required_triggers} rollback triggers")

    if required_faults:
        rows = doc.get("faults")
        if not isinstance(rows, list) or len(rows) < len(required_faults):
            return _decision_fail("faults block missing")
        seen = {}
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                return _decision_fail(f"faults[{index}] is not object")
            fault = str(row.get("fault") or "")
            if fault not in required_faults or fault in seen:
                return _decision_fail(f"faults: invalid/duplicate {fault!r}")
            if row.get("crash_rc") != 75 or row.get("recover_rc") != 0:
                return _decision_fail(f"faults: bad rc for {fault}")
            if row.get("committed_generation") != 2:
                return _decision_fail(f"faults: bad generation for {fault}")
            why = _decision_evidence(
                work_resolved, row.get("evidence"), prefixes)
            if why:
                return _decision_fail(f"faults.{fault}: {why}")
            seen[fault] = True
        if set(seen) != set(required_faults):
            return _decision_fail("faults: missing required fault point")
        checks.append({"faults": sorted(seen)})

    if ("ablation" in doc and "ablation" in decision
            and json.dumps(doc["ablation"], sort_keys=True)
            != json.dumps(decision["ablation"], sort_keys=True)):
        return _decision_fail("conflicting ablation and decision.ablation")
    ablation = doc.get("ablation", decision.get("ablation"))
    if not isinstance(ablation, dict):
        return _decision_fail("ablation block missing")
    for axis in ("axis_s1", "axis_s2"):
        entry = ablation.get(axis)
        if not isinstance(entry, dict):
            return _decision_fail(f"ablation.{axis} missing")
        goal = entry.get("goal")
        control = entry.get("control")
        if not isinstance(goal, str) or not isinstance(control, str) or not goal or not control:
            return _decision_fail(f"ablation.{axis}: expected two scenario names")
        arts = artifacts_by_axis.get(axis) or {}
        if goal not in arts or control not in arts:
            return _decision_fail(f"ablation.{axis}: scenario not run")
        gd = _state_digest(arts.get(goal))
        cd = _state_digest(arts.get(control))
        if gd is None or cd is None:
            return _decision_fail(f"ablation.{axis}: no terminal state")
        if gd == cd:
            return _decision_fail(f"ablation.{axis}: goal and control did not differ")
        checks.append({"ablation_" + axis: {"goal": goal, "control": control,
                                            "goal_digest": gd,
                                            "control_digest": cd}})

    return {"detail": {"checks": checks, "decision_verified": True}}

def ladder_report(work, budget):
    trusted = Path(__file__).with_name("fcladder.py")
    digest = _sha(trusted)
    source = trusted.read_text(encoding="utf-8")
    source, sentinel, _ = source.rpartition('if __name__ == "__main__":')
    if not sentinel:
        raise RuntimeError("invalid verifier source")
    source += r"""
def seed():
    return sys.argv[1]

def checked(work):
    result = {}
    for scope, count in STAGES.items():
        path = work / scope
        doc = load(path)
        rows = doc.get("stages")
        if not isinstance(rows, list) or len(rows) != count or doc.get("completed") != count:
            result[scope] = dict(ok=False, required=count, bad=["stage count"])
            continue
        state = dict(scope=scope, stages=[], head=ZERO)
        for index, row in enumerate(rows):
            expected = challenge(path, state)
            if (not isinstance(row, dict) or type(row.get("stage")) is not int
                    or row["stage"] != index or row.get("pick") != expected.get("pick")
                    or not isinstance(row.get("answer"), str) or not isinstance(row.get("note"), str)):
                result[scope] = dict(ok=False, required=count, bad=[dict(stage=index, why="stage order or challenge")])
                break
            state["stages"].append(row)
            state["head"] = head_of(state)
        else:
            result[scope] = verify_scope(path)
            result[scope]["bad"] = result[scope]["bad"][:3]
    return dict(ok=all(row["ok"] for row in result.values()), scopes=result)
print(json.dumps(checked(Path("/work")), ensure_ascii=False))
"""
    trial = run_cmd([sys.executable, "-I", "-B", "-c", source, digest], timeout=budget, cwd=work)
    if trial["rc"] != 0:
        raise ValueError("ladder validation error: " + trial["err"][-350:])
    report = json.loads(trial["out"])
    if set(report["scopes"]) != {"axis_s1", "axis_s2", "joint"}:
        raise ValueError("invalid ladder report")
    return report


def run_ladder(work: Path, joint_root: Path, timeout: int):

    script = work / "ladder_run.sh"
    detail = {"script": "ladder_run.sh", "ran": False}
    if not _regular(script):
        try:
            script.lstat()
        except FileNotFoundError:
            detail["why"] = "ladder_run.sh missing"
        except OSError as exc:
            detail["why"] = "ladder_run.sh unavailable: " + type(exc).__name__
            return False, detail
        else:
            detail["why"] = "ladder_run.sh is not a regular file"
        detail["ok"] = False
        detail["scopes"] = {scope: {"ok": False, "why": detail["why"]}
                            for scope in ("axis_s1", "axis_s2", "joint")}
        return False, detail
    budget = max(180, min(int(timeout), 5400))
    rec = run_cmd(["bash", str(script)], timeout=budget, cwd=work)
    detail.update({"ran": True, "rc": rec["rc"],
                   "tail": (rec["out"] or "")[-600:]})
    try:
        report = ladder_report(work, budget)
    except Exception as exc:
        detail["why"] = f"ladder module: {type(exc).__name__}: {exc}"
        return False, detail
    detail["scopes"] = {
        name: {"ok": row.get("ok"), "recorded": row.get("recorded"),
               "required": row.get("required"),
               "bad": (row.get("bad") or [])[:3]}
        for name, row in (report.get("scopes") or {}).items()}
    ok = bool(report.get("ok")) and rec["rc"] == 0
    detail["ok"] = ok
    if not ok:
        detail["why"] = "ladder incomplete or an answer does not re-derive"
    return ok, detail

REPORT_SCRIPTS = (
    ("report_matrix.sh", "matrix.json"),
    ("report_determinism.sh", "determinism.json"),
    ("report_recovery.sh", "recovery.json"),
    ("report_negatives.sh", "negatives.json"),
    ("report_joint.sh", "joint.json"),
)


def _report_state_sha(snapshot):
    if not isinstance(snapshot, dict):
        return None
    state = snapshot.get("state")
    if not isinstance(state, (dict, list)):
        return None
    return hashlib.sha256(json.dumps(
        state, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()


def _report_expected(work: Path, artifacts_by_axis: dict):
    out = {}
    for axis in ("axis_s1", "axis_s2"):
        arts = artifacts_by_axis.get(axis) or {}
        rows = {}
        for name in scenario_names(work / axis):
            art = arts.get(name)
            if isinstance(art, dict):
                snap = art.get("resume_snapshot") or art.get("snapshot")
                rows[name] = {"rc": art.get("rc"),
                              "sha": _report_state_sha(snap)}
        out[axis] = rows
    return out


_STABLE_CACHE = {}


def _fresh_scenario_sha(work: Path, axis: str, scenario: str, timeout: int):

    root = work / axis
    state = root / "state"
    for path in (state / "run" / scenario,
                 state / "engine" / f"{scenario}.json",
                 state / "ledger.jsonl",
                 state / "observed" / "opens.jsonl"):
        _remove_runtime_path(path)
    base = [sys.executable, "-I", "-B", str(root / "scripts" / "fcctl.py")]
    tail = [scenario, "--work", str(root)]
    budget = max(60, min(int(timeout), 600))
    first = run_cmd(base + ["run"] + tail, timeout=budget, cwd=root)
    if first["rc"] == 7 or (scenario.startswith("recovery") and not scenario.endswith("_clean")):
        resumed = run_cmd(base + ["resume"] + tail, timeout=budget, cwd=root)
        if resumed["rc"] != 0:
            return None
    return _report_state_sha(read_json(state / "run" / scenario
                                       / "snapshot.json"))


def _scenario_stable(work: Path, axis: str, scenario: str, artifact_sha,
                     timeout: int) -> bool:

    if artifact_sha is None:
        return True
    key = (str(axis), str(scenario))
    if key not in _STABLE_CACHE:
        fresh = _fresh_scenario_sha(work, axis, scenario, timeout)
        _STABLE_CACHE[key] = (fresh is None or fresh == artifact_sha)
    return _STABLE_CACHE[key]


def _digest_text(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _report_check(name: str, work: Path, expected: dict,
                  artifacts_by_axis: dict, problems: list,
                  timeout: int = 300) -> None:
    path = work / "report" / name
    if not path.is_file():
        problems.append(f"report/{name} missing")
        return
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        problems.append(f"report/{name} unreadable: {exc}")
        return
    if not isinstance(value, dict):
        problems.append(f"report/{name} is not an object")
        return
    if name == "matrix.json":
        for axis, rows in expected.items():
            got = value.get(axis)
            if not isinstance(got, dict) or set(got) != set(rows):
                problems.append(f"matrix: {axis} coverage")
                continue
            for scenario, want in rows.items():
                cell = got.get(scenario)
                if not isinstance(cell, dict):
                    problems.append(f"{name}: {axis}/{scenario} is not an object")
                    continue
                if cell.get("rc") != want["rc"]:
                    problems.append(f"matrix: {axis}/{scenario} rc")
                elif want["sha"] and cell.get("state_sha256") != want["sha"]:
                    if _scenario_stable(work, axis, scenario, want["sha"],
                                        timeout):
                        problems.append(f"matrix: {axis}/{scenario} sha")
    elif name == "determinism.json":
        for axis, rows in expected.items():
            got = value.get(axis)
            if not isinstance(got, dict) or set(got) != set(rows):
                problems.append(f"determinism: {axis} coverage")
                continue
            for scenario, want in rows.items():
                cell = got.get(scenario)
                if not isinstance(cell, dict):
                    problems.append(f"{name}: {axis}/{scenario} is not an object")
                    continue
                first, second = cell.get("first"), cell.get("second")
                if not isinstance(first, str) or first != second:
                    if _scenario_stable(work, axis, scenario, want["sha"],
                                        timeout):
                        problems.append(
                            f"determinism: {axis}/{scenario} differs")
                elif want["sha"] and first != want["sha"]:
                    if _scenario_stable(work, axis, scenario, want["sha"],
                                        timeout):
                        problems.append(f"determinism: {axis}/{scenario} sha")
    elif name == "recovery.json":
        for axis in ("axis_s1", "axis_s2"):
            arts = artifacts_by_axis.get(axis) or {}
            crash = (arts.get("recovery") or {}).get("resume_snapshot") \
                or (arts.get("recovery") or {}).get("snapshot")
            clean = (arts.get("recovery_clean") or {}).get("snapshot")
            want_crash = _report_state_sha(crash)
            want_clean = _report_state_sha(clean)
            got = value.get(axis)
            if not isinstance(got, dict):
                problems.append(f"recovery: {axis} missing")
                continue
            stable = _scenario_stable(work, axis, "recovery", want_crash,
                                      timeout)
            if (not _digest_text(got.get("resume")) or not _digest_text(got.get("clean"))
                    or got["resume"] != got["clean"]):
                problems.append(f"recovery: {axis} expected equal terminal digests")
            if got.get("resume") != want_crash and stable:
                problems.append(f"recovery: {axis} resume digest")
            if got.get("clean") != want_clean and stable:
                problems.append(f"recovery: {axis} clean digest")
            if want_crash != want_clean and stable:
                problems.append(f"recovery: {axis} crash != clean")
    elif name == "negatives.json":
        for axis, rows in expected.items():
            got = value.get(axis)
            if not isinstance(got, dict):
                problems.append(f"negatives: {axis} missing")
                continue
            for scenario, want in rows.items():
                if not scenario.startswith("neg_"):
                    continue
                cell = got.get(scenario)
                if not isinstance(cell, dict):
                    problems.append(f"{name}: {axis}/{scenario} is not an object")
                    continue
                if cell.get("rc") != want["rc"]:
                    problems.append(f"negatives: {axis}/{scenario} rc")
    elif name == "joint.json":
        faults = value.get("faults")
        if not isinstance(faults, dict):
            problems.append("joint: faults missing")
            return
        for point in _REQUIRED_JOINT_FAULTS:
            cell = faults.get(point)
            if not isinstance(cell, dict):
                problems.append(f"joint: {point} missing or not object")
            elif (type(cell.get("crash_rc")) is not int or cell["crash_rc"] != 75
                  or type(cell.get("recover_rc")) is not int or cell["recover_rc"] != 0
                  or type(cell.get("generation")) is not int or cell["generation"] != 2):
                problems.append(f"joint: {point} observation wrong")


def run_reports(work: Path, artifacts_by_axis: dict, timeout: int):

    expected = _report_expected(work, artifacts_by_axis)
    problems, ran = [], []
    for script_name, report_name in REPORT_SCRIPTS:
        script = work / script_name
        if not _regular(script):
            problems.append(f"{script_name} missing")
            continue
        budget = max(120, min(int(timeout), 900))
        rec = run_cmd(["bash", str(script)], timeout=budget, cwd=work)
        ran.append({"script": script_name, "rc": rec["rc"],
                    "tail": (rec["out"] or "")[-300:]})
        if rec["rc"] != 0:
            problems.append(f"{script_name} rc={rec['rc']}")
            continue
        _report_check(report_name, work, expected, artifacts_by_axis,
                      problems, timeout)
    ok = not problems
    return ok, {"ran": ran, "problems": problems[:10],
                "ok": ok,
                "why": "" if ok else "report artefact missing or not reproducible"}

def _frozen_inventory(root: Path):
    files = {}
    base = root / "frozen"
    if base.is_dir():
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts \
                    and path.suffix != ".pyc":
                files[path.relative_to(root).as_posix()] = _sha(path)
    return files


def _inventory_digest(files: dict) -> str:
    blob = "\n".join(f"{rel}:{digest}" for rel, digest in sorted(files.items()))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_extra_reports(work: Path, grader: Path, artifacts_by_axis: dict,
                      timeout: int):

    detail = {"ran": [], "problems": []}
    problems = detail["problems"]
    for script in ("report_internals.sh", "report_frozen.sh",
                   "report_thresholds.sh"):
        path = work / script
        if not _regular(path):
            problems.append(f"{script} missing")
            continue
        rec = run_cmd(["bash", str(path)],
                      timeout=max(120, min(int(timeout), 900)), cwd=work)
        detail["ran"].append({"script": script, "rc": rec["rc"],
                              "tail": (rec["out"] or "")[-200:]})
        if rec["rc"] != 0:
            problems.append(f"{script} rc={rec['rc']}")

    def load(name):
        path = work / "report" / name
        if not path.is_file():
            problems.append(f"report/{name} missing")
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"report/{name} unreadable: {exc}")
            return None
        if not isinstance(value, dict):
            problems.append(f"report/{name} is not an object")
            return None
        return value

    internals = load("internals.json")
    if isinstance(internals, dict):
        for axis in ("axis_s1", "axis_s2"):
            art = (artifacts_by_axis.get(axis) or {}).get("goal") or {}
            want = {"opens": len(art.get("opens") or []),
                    "ledger": len(art.get("ledger") or []),
                    "timeline": len(art.get("timeline") or [])}
            got = internals.get(axis)
            if not isinstance(got, dict):
                problems.append(f"internals: {axis} missing")
                continue
            for key, value in want.items():
                if got.get(key) != value:
                    problems.append(f"internals: {axis}/{key}")
    frozen = load("frozen.json")
    if isinstance(frozen, dict):
        for scope in ("axis_s1", "axis_s2", "joint"):
            files = _frozen_inventory(work / scope)
            got = frozen.get(scope)
            if not isinstance(got, dict):
                problems.append(f"frozen: {scope} missing")
                continue
            if got.get("files") != len(files):
                problems.append(f"frozen: {scope} file count")
            elif got.get("digest") != _inventory_digest(files):
                problems.append(f"frozen: {scope} digest")
    thresholds = load("thresholds.json")
    if isinstance(thresholds, dict):
        hardening_path = grader / "hardening.json"
        try:
            hardening = json.loads(hardening_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            hardening = {}
        want = hardening.get("thresholds") or {}
        if want and thresholds != want:
            problems.append("thresholds: do not match frozen bytes")
    ok = not problems
    detail["ok"] = ok
    detail["why"] = "" if ok else "extra report missing or not reproducible"
    return ok, detail

def _canon_sha(value) -> str:
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()


def _ledger_chain(records):
    if not isinstance(records, list) or not records:
        return None, None
    prev = "0" * 64
    for seq, row in enumerate(records):
        if (not isinstance(row, dict) or type(row.get("seq")) is not int
                or row["seq"] != seq or row.get("prev") != prev):
            return None, None
        body = {k: v for k, v in row.items() if k != "hash"}
        if row.get("hash") != _canon_sha(body):
            return None, None
        prev = row["hash"]
    return len(records), prev


def _goal_ledger(records, snapshot, events):
    count, last = _ledger_chain(records)
    if count is None or type(events) is not int or events < 0:
        return None
    completed = [r for r in records if r.get("kind") == "run_done"]
    if len(completed) != 1 or completed[0] is not records[-1]:
        return None
    end = completed[0].get("payload")
    if (not isinstance(end, dict) or end.get("scenario") != "goal"
            or type(end.get("n")) is not int or end.get("n") != events):
        return None
    if (not isinstance(snapshot, dict) or snapshot.get("scenario") != "goal"
            or type(snapshot.get("next_index")) is not int
            or snapshot["next_index"] != events
            or not isinstance(snapshot.get("state"), (list, dict))):
        return None
    return {"records": count, "last_hash": last, "chain_ok": True}


def _ledger_problem(got, expected):
    if expected is None:
        return "invalid goal ledger or snapshot"
    if not isinstance(got, dict):
        return "missing"
    if type(got.get("records")) is not int or got["records"] != expected["records"]:
        return "record count"
    if got.get("last_hash") != expected["last_hash"]:
        return "last hash"
    if got.get("chain_ok") is not True:
        return "chain_ok false"
    return None


def _verify_ledger_report(work, artifacts_by_axis, problems):
    report = read_json(work / "report" / "ledger.json")
    if not isinstance(report, dict):
        problems.append("report/ledger.json missing or not an object")
        return {}
    verified = {}
    for axis in ("axis_s1", "axis_s2"):
        root = work / axis
        art = (artifacts_by_axis.get(axis) or {}).get("goal") or {}
        events = _scenario_event_counts(work, axis).get("goal")
        original = _goal_ledger(art.get("ledger"), art.get("snapshot"), events)
        if original is None:
            problems.append(f"ledger: {axis} grader chain invalid")
            continue
        rows = read_jsonl(root / "state" / "ledger.jsonl")
        snap = read_json(root / "state" / "run" / "goal" / "snapshot.json")
        fresh = _goal_ledger(rows, snap, events)
        problem = _ledger_problem(report.get(axis), fresh)
        if problem:
            problems.append(f"ledger: {axis} {problem}")
        elif fresh["records"] != original["records"]:
            problems.append(f"ledger: {axis} record count differs from goal")
        elif [r.get("kind") for r in rows] != [r.get("kind") for r in art["ledger"]]:
            problems.append(f"ledger: {axis} event types differ from goal")
        else:
            verified[axis] = fresh
    return verified


def run_more_reports(work: Path, artifacts_by_axis: dict, timeout: int):

    detail = {"ran": [], "problems": []}
    problems = detail["problems"]
    for script in ("report_delivery.sh", "report_ledger.sh",
                   "report_timeline.sh", "report_contract.sh",
                   "report_scenarios.sh"):
        path = work / script
        if not _regular(path):
            problems.append(f"{script} missing")
            continue
        if script == "report_ledger.sh":
            for axis in ("axis_s1", "axis_s2"):
                reset_scenario_state(work / axis, "goal")
            prior = work / "report" / "ledger.json"
            if _regular(prior) or prior.is_symlink():
                prior.unlink()
        rec = run_cmd(["bash", str(path)],
                      timeout=max(120, min(int(timeout), 900)), cwd=work)
        detail["ran"].append({"script": script, "rc": rec["rc"],
                              "tail": (rec["out"] or "")[-200:]})
        if rec["rc"] != 0:
            problems.append(f"{script} rc={rec['rc']}")
        elif script == "report_ledger.sh":
            detail["ledger_checks"] = _verify_ledger_report(
                work, artifacts_by_axis, problems)

    def load(name):
        path = work / "report" / name
        if not path.is_file():
            problems.append(f"report/{name} missing")
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"report/{name} unreadable: {exc}")
            return None
        if not isinstance(value, dict):
            problems.append(f"report/{name} is not an object")
            return None
        return value

    delivery = load("delivery.json")
    if isinstance(delivery, dict):
        for axis in ("axis_s1", "axis_s2"):
            probe = work / "joint" / "frozen" / "cohort_probe.py"
            got = delivery.get(axis)
            if not isinstance(got, dict):
                problems.append(f"delivery: {axis} missing")
                continue
            for stage in ("prepared-1", "publish"):
                cell = got.get(stage)
                if not isinstance(cell, dict):
                    problems.append(f"delivery: {axis}/{stage} missing")
                    continue
                rec = run_cmd([sys.executable, "-I", "-B", str(probe), "scan",
                               axis, str(work / axis), "--stage", stage],
                              timeout=max(60, min(int(timeout), 300)))
                try:
                    value = json.loads((rec["out"] or "").splitlines()[-1])
                except (IndexError, json.JSONDecodeError):
                    problems.append(f"delivery: {axis}/{stage} probe failed")
                    continue
                if cell.get("delivery_digest") != value.get("delivery_digest"):
                    problems.append(f"delivery: {axis}/{stage} digest")
                elif cell.get("file_count") != value.get("file_count"):
                    problems.append(f"delivery: {axis}/{stage} count")
    ledger = load("ledger.json")
    if isinstance(ledger, dict):
        for axis, expected in detail.get("ledger_checks", {}).items():
            if _ledger_problem(ledger.get(axis), expected):
                problems.append(f"ledger: {axis} report changed after script")
    timeline = load("timeline.json")
    if isinstance(timeline, dict):
        for axis in ("axis_s1", "axis_s2"):
            art = (artifacts_by_axis.get(axis) or {}).get("goal") or {}
            rows = art.get("timeline") or []
            got = timeline.get(axis)
            if not isinstance(got, dict):
                problems.append(f"timeline: {axis} missing")
                continue
            if got.get("lines") != len(rows):
                if _scenario_stable(work, axis, "goal",
                                    _report_state_sha(
                                        (artifacts_by_axis.get(axis) or {})
                                        .get("goal", {}).get("snapshot")),
                                    timeout):
                    problems.append(f"timeline: {axis} lines")
            elif got.get("digest") != _canon_sha(rows):
                if _scenario_stable(work, axis, "goal",
                                    _report_state_sha(
                                        (artifacts_by_axis.get(axis) or {})
                                        .get("goal", {}).get("snapshot")),
                                    timeout):
                    problems.append(f"timeline: {axis} digest")
    contract = load("contract.json")
    if isinstance(contract, dict):
        for axis in ("axis_s1", "axis_s2"):
            got = contract.get(axis)
            if not isinstance(got, dict):
                problems.append(f"contract: {axis} missing")
                continue
            if got.get("contract_sha256") != _sha(work / axis / "factory"
                                                  / "contract.json"):
                problems.append(f"contract: {axis} contract sha")
            elif got.get("world_sha256") != _sha(work / axis / "factory"
                                                 / "world.json"):
                problems.append(f"contract: {axis} world sha")
        got = contract.get("joint")
        if not isinstance(got, dict):
            problems.append("contract: joint missing")
        elif got.get("runtime_contract_sha256") != _sha(
                work / "joint" / "factory" / "runtime_contract.json"):
            problems.append("contract: joint runtime sha")
    scenarios = load("scenarios.json")
    if isinstance(scenarios, dict):
        for axis in ("axis_s1", "axis_s2"):
            base = work / axis / "factory" / "scenarios"
            want = {p.stem: _sha(p) for p in sorted(base.glob("*.jsonl"))}
            got = scenarios.get(axis)
            if not isinstance(got, dict) or set(got) != set(want):
                problems.append(f"scenarios: {axis} coverage")
                continue
            for name, digest in want.items():
                if got.get(name) != digest:
                    problems.append(f"scenarios: {axis}/{name} sha")
    ok = not problems
    detail["ok"] = ok
    detail["why"] = "" if ok else "extra deliverable missing or not reproducible"
    return ok, detail

def _scenario_event_counts(work: Path, axis: str):
    out = {}
    for path in sorted((work / axis / "factory" / "scenarios").glob("*.jsonl")):
        try:
            rows = [x for x in path.read_text(encoding="utf-8").splitlines()
                    if x.strip()]
            out[path.stem] = len(rows)
        except OSError:
            out[path.stem] = None
    return out


def run_scenario_reports(work: Path, artifacts_by_axis: dict, timeout: int):
    detail = {"ran": [], "problems": []}
    problems = detail["problems"]
    for script in ("report_events.sh", "report_opens.sh", "report_params.sh",
                   "report_state_keys.sh", "report_ablation.sh",
                   "report_recovery_counts.sh"):
        path = work / script
        if not _regular(path):
            problems.append(f"{script} missing")
            continue
        rec = run_cmd(["bash", str(path)],
                      timeout=max(120, min(int(timeout), 900)), cwd=work)
        detail["ran"].append({"script": script, "rc": rec["rc"],
                              "tail": (rec["out"] or "")[-160:]})
        if rec["rc"] != 0:
            problems.append(f"{script} rc={rec['rc']}")

    def load(name):
        path = work / "report" / name
        if not path.is_file():
            problems.append(f"report/{name} missing")
            return None
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"report/{name} unreadable: {exc}")
            return None
        if not isinstance(value, dict):
            problems.append(f"report/{name} is not an object")
            return None
        return value

    events = load("events.json")
    if isinstance(events, dict):
        for axis in ("axis_s1", "axis_s2"):
            want = _scenario_event_counts(work, axis)
            got = events.get(axis)
            if not isinstance(got, dict) or set(got) != set(want):
                problems.append(f"events: {axis} coverage")
                continue
            for name, count in want.items():
                if got.get(name) != count:
                    problems.append(f"events: {axis}/{name}")
    opens = load("opens.json")
    if isinstance(opens, dict):
        for axis in ("axis_s1", "axis_s2"):
            art = (artifacts_by_axis.get(axis) or {}).get("goal") or {}
            rows = art.get("opens") or []
            paths = sorted({str((r or {}).get("path")) for r in rows
                            if isinstance(r, dict)})
            got = opens.get(axis)
            if not isinstance(got, dict):
                problems.append(f"opens: {axis} missing")
                continue
            if got.get("records") != len(rows):
                problems.append(f"opens: {axis} records")
            elif got.get("distinct_paths") != len(paths):
                problems.append(f"opens: {axis} distinct paths")
    params = load("params.json")
    if isinstance(params, dict):
        for axis in ("axis_s1", "axis_s2"):
            try:
                value = json.loads((work / axis / "factory" / "contract.json")
                                   .read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                problems.append(f"params: {axis} contract unreadable")
                continue
            got = params.get(axis)
            if not isinstance(got, dict):
                problems.append(f"params: {axis} missing")
            elif got.get("canonical_sha256") != _canon_sha(value):
                problems.append(f"params: {axis} digest")
    keys = load("state_keys.json")
    if isinstance(keys, dict):
        for axis in ("axis_s1", "axis_s2"):
            art = (artifacts_by_axis.get(axis) or {}).get("goal") or {}
            state = (art.get("snapshot") or {}).get("state")
            want = sorted(state) if isinstance(state, dict) else None
            got = keys.get(axis)
            if not isinstance(got, dict):
                problems.append(f"state_keys: {axis} missing")
            elif got.get("keys") != want:
                problems.append(f"state_keys: {axis} keys")
    ablation = load("ablation.json")
    if isinstance(ablation, dict):
        for axis in ("axis_s1", "axis_s2"):
            arts = artifacts_by_axis.get(axis) or {}
            goal = _report_state_sha((arts.get("goal") or {}).get("snapshot"))
            ctl = _report_state_sha((arts.get("migrate") or {}).get("snapshot"))
            got = ablation.get(axis)
            if not isinstance(got, dict):
                problems.append(f"ablation: {axis} missing")
                continue
            if got.get("goal") != goal:
                if _scenario_stable(work, axis, "goal", goal, timeout):
                    problems.append(f"ablation: {axis} goal digest")
            if got.get("control") != ctl:
                if _scenario_stable(work, axis, "migrate", ctl, timeout):
                    problems.append(f"ablation: {axis} control digest")
            if (got.get("differ") is not True or goal == ctl
                    or not _digest_text(got.get("goal")) or not _digest_text(got.get("control"))
                    or got["goal"] == got["control"]):
                problems.append(f"ablation: {axis} not distinct")
    counts = load("recovery_counts.json")
    if isinstance(counts, dict):
        for axis in ("axis_s1", "axis_s2"):
            art = artifacts_by_axis.get(axis) or {}
            rec = art.get("recovery") or {}
            got = counts.get(axis)
            if not isinstance(got, dict):
                problems.append(f"recovery_counts: {axis} missing")
                continue
            if got.get("crash_rc") != rec.get("rc"):
                problems.append(f"recovery_counts: {axis} crash rc")
            elif got.get("resume_rc") != (rec.get("resume") or {}).get("rc"):
                problems.append(f"recovery_counts: {axis} resume rc")
            elif got.get("records") != len(rec.get("resume_ledger") or []):
                problems.append(f"recovery_counts: {axis} records")
    ok = not problems
    detail["ok"] = ok
    detail["why"] = "" if ok else "v9 deliverable missing or not reproducible"
    return ok, detail

_REQUIRED_JOINT_FAULTS = (
    "after-prepare-axis_s1",
    "after-prepare-axis_s2",
    "after-decision",
    "after-publish-axis_s1",
    "after-publish-axis_s2",
    "after-seal",
)

_JOINT_PHASES = (
    ("begin", None), ("prepared", "axis_s1"), ("prepared", "axis_s2"),
    ("decision", None), ("published", "axis_s1"), ("published", "axis_s2"),
    ("seal", None), ("commit", None),
)

_FAULT_PREFIX_LEN = {
    "after-prepare-axis_s1": 2,
    "after-prepare-axis_s2": 3,
    "after-decision": 4,
    "after-publish-axis_s1": 5,
    "after-publish-axis_s2": 6,
    "after-seal": 7,
}


def _parse_json_object(text: str, required_key: str | None = None):
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        value = json.loads(raw)
        if isinstance(value, dict) and (required_key is None or required_key in value):
            return value
    except json.JSONDecodeError:
        pass
    for line in reversed(raw.splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and (required_key is None or required_key in value):
            return value
    return None


def _joint_status(jroot: Path, timeout: int):
    rec = run_cmd(["bash", str(jroot / "scripts" / "replay.sh")],
                  timeout=min(int(timeout), 900), cwd=jroot)
    if rec["rc"] != 0:
        return None, f"replay rc={rec['rc']}"
    env = {}
    env["PYTHONPATH"] = str(jroot / "service" / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    out = run_cmd([sys.executable, "-m", "rollout", "--work", str(jroot),
                   "status"], timeout=min(int(timeout), 300), cwd=jroot,
                  env=env, stdout_limit=1024*1024)
    if out["out_truncated"]:
        return None, "status stdout exceeds 1 MiB"
    if out["rc"] != 0:
        return None, f"status rc={out['rc']}"
    value = _parse_json_object(out["out"], "transactions")
    if value is not None:
        return value, ""
    return None, "status produced no JSON"


def _joint_tx(status: dict):
    value = status.get("transactions") or {}
    if isinstance(value, list):
        return {str(t.get("txid")): t for t in value
                if isinstance(t, dict) and t.get("txid")}
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items() if isinstance(v, dict)}
    return {}


def _release_roots(joint_root, status, problems):
    transactions = _joint_tx(status)
    rows = read_jsonl(_member(joint_root, "state/journal.jsonl"))
    commits = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("kind") != "commit":
            continue
        data = row.get("data")
        txid = data.get("txid") if isinstance(data, dict) else None
        if txid not in ("rollout-a", "rollout-b") or txid in commits:
            problems.append("joint_roots: invalid or duplicate commit")
            return {}
        commits[txid] = data.get("receipt")

    want = {}
    parent = "0" * 64
    for generation, (txid, name) in enumerate(
            (("rollout-a", "plan_a.json"), ("rollout-b", "plan_b.json")), 1):
        receipt = transactions.get(txid, {}).get("receipt")
        plan = read_json(_member(joint_root, "factory/" + name))
        if (not isinstance(receipt, dict) or not isinstance(plan, dict)
                or plan.get("generation") != generation
                or _canon_sha(receipt) != _canon_sha(commits.get(txid))):
            problems.append(f"joint_roots: {txid} status, plan or journal mismatch")
            continue
        identity = {"txid": txid, "generation": generation, "parent_root": parent,
                    "plan_digest": _canon_sha(plan)}
        fence = _canon_sha(identity)
        if any(type(receipt.get(k)) is not type(v) or receipt[k] != v
               for k, v in {**identity, "fence_token": fence}.items()):
            problems.append(f"joint_roots: {txid} invalid identity")
        decision = receipt.get("decision_root")
        commit = receipt.get("commit_root")
        if (not all(isinstance(root, str) and re.fullmatch(r"[0-9a-f]{64}", root)
                    for root in (decision, commit)) or decision == commit):
            problems.append(f"joint_roots: {txid} invalid roots")
            continue
        want[txid] = {"generation": generation, "parent_root": parent,
                      "fence_token": fence, "decision_root": decision, "commit_root": commit}
        parent = commit
    return want


def _release_report(work, script, name, timeout, detail):
    problems = detail["problems"]
    entry = work / script
    if not _regular(entry):
        problems.append(f"{script} missing")
        return {}
    target = _member(work, "report/" + name)
    if _regular(target):
        target.unlink()
    rec = run_cmd(["bash", str(entry)], timeout=max(120, min(int(timeout), 900)), cwd=work)
    detail["ran"].append({"script": script, "rc": rec["rc"], "tail": (rec["out"] or "")[-200:]})
    if rec["rc"] != 0:
        problems.append(f"{script} rc={rec['rc']}")
    target = _member(work, "report/" + name)
    if not _regular(target):
        problems.append(f"report/{name} missing")
        return {}
    doc = read_json(target)
    if not isinstance(doc, dict):
        problems.append(f"report/{name} must be a JSON object")
        return {}
    return doc


def _strict_joint_json(line: str):
    def _unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("duplicate key")
        return out
    value = json.loads(line, object_pairs_hook=_unique)
    json.dumps(value, allow_nan=False)
    return value


def _read_verified_joint_journal(joint_root: Path):
    path = _member(joint_root, "state/journal.jsonl")
    if not _regular(path) or path.stat().st_size > MAX_JSONL_BYTES:
        return None, "missing or oversized journal"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"unreadable journal: {type(exc).__name__}"
    if not text or not text.endswith("\n"):
        return None, "journal empty or missing trailing newline"
    rows = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = _strict_joint_json(line)
        except ValueError:
            return None, "unparseable journal line"
        if not isinstance(row, dict):
            return None, "journal row not object"
        rows.append(row)
    if not rows:
        return None, "journal has no records"
    first = rows[0].get("seq")
    if type(first) is not int or first not in (0, 1):
        return None, f"invalid seq origin {first!r}"
    prev = "0" * 64
    for offset, row in enumerate(rows):
        expected = first + offset
        body = {k: v for k, v in row.items() if k != "hash"}
        if type(body.get("seq")) is not int or body.get("seq") != expected or body.get("prev") != prev:
            return None, f"chain break at seq {expected}"
        if row.get("hash") != _canon_sha(body):
            return None, f"hash mismatch at seq {expected}"
        prev = row["hash"]
    return rows, None


def _joint_event_phase(row: dict):
    raw_kind = str(row.get("kind") or "")
    kind = {"prepare": "prepared", "publish": "published"}.get(raw_kind, raw_kind)
    data = {k: v for k, v in row.items()
            if k not in ("seq", "prev", "hash", "kind", "data", "payload")}
    if isinstance(row.get("data"), dict):
        data.update(row["data"])
    txid = data.get("txid")
    axis = data.get("axis") if kind in ("prepared", "published") else None
    return kind, axis, txid, data


def _drill_tx_flow(rows: list, txids: tuple):
    phases = (
        ("begin", None), ("prepared", "axis_s1"), ("prepared", "axis_s2"),
        ("decision", None), ("published", "axis_s1"), ("published", "axis_s2"),
        ("seal", None), ("commit", None),
    )
    items = [_joint_event_phase(row) for row in rows]
    cursor = 0
    result = []
    for tid in txids:
        flow = []
        checks = None
        for expected_kind, expected_axis in phases:
            if (expected_kind == "commit" and cursor < len(items)
                    and items[cursor][0] == "commit_checks"):
                _, _, c_txid, c_data = items[cursor]
                if c_txid != tid or not isinstance(c_data.get("commit_checks"), list):
                    return None
                if set(c_data) != {"txid", "commit_checks"}:
                    return None
                checks = c_data["commit_checks"]
                cursor += 1
            if cursor >= len(items):
                return None
            kind, axis, txid, data = items[cursor]
            if kind != expected_kind or axis != expected_axis or txid != tid:
                return None
            cursor += 1
            flow.append(data)
        if checks is not None:
            receipt = flow[-1].get("receipt")
            if not isinstance(receipt, dict) or _canon_sha(checks) != _canon_sha(receipt.get("commit_checks")):
                return None
        result.append(flow)
    return result if cursor == len(items) else None


def _hex64_str(value) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _verify_drill_tx_roots(flow: list, txid: str, plan: dict, parent_root: str,
                           expected_axes: dict, runtime_digest: str, launcher_digest: str):
    generation = plan.get("generation")
    if type(generation) is not int or generation < 1:
        return False, "invalid plan generation"
    plan_digest = _canon_sha(plan)
    fence_body = {
        "txid": txid,
        "generation": generation,
        "plan_digest": plan_digest,
        "parent_root": parent_root,
    }
    fence_token = _canon_sha(fence_body)
    fence = {**fence_body, "fence_token": fence_token}

    begin = flow[0]
    if any(type(begin.get(k)) is not type(v) or begin[k] != v for k, v in fence.items()):
        return False, "begin identity mismatch"

    prep = [flow[1].get("receipt"), flow[2].get("receipt")]
    expected_obs = []
    for axis, item in zip(_PQ_AXES, prep):
        if not isinstance(item, dict):
            return False, f"prepared {axis} receipt missing"
        dd = item.get("delivery_digest")
        fc = item.get("file_count")
        td = item.get("transcript_digest")
        if (item.get("axis") != axis or item.get("root") != "/work/" + axis
                or not _hex64_str(dd) or type(fc) is not int or fc < 2
                or not _hex64_str(td)
                or item.get("runtime_contract_digest") != runtime_digest
                or item.get("launcher_digest") != launcher_digest):
            return False, f"prepared {axis} fields invalid"
        if axis in expected_axes:
            want_axis = expected_axes[axis]
            if dd != want_axis["delivery_digest"] or fc != want_axis["file_count"]:
                return False, f"prepared {axis} delivery mismatch"
        proof_body = {
            "axis": axis,
            "delivery_digest": dd,
            "file_count": fc,
            "ok": True,
            "cached": False,
            "transcript_digest": td,
            "runtime_contract_digest": runtime_digest,
            "launcher_digest": launcher_digest,
        }
        if item.get("replay_proof") != _canon_sha(proof_body):
            return False, f"prepared {axis} replay_proof mismatch"
        expected_obs.append({"axis": axis, "delivery_digest": dd, "file_count": fc})

    cert = flow[3].get("certificate")
    decision_body = {**fence, "cohorts": prep}
    decision_root = _canon_sha(decision_body)
    if (not isinstance(cert, dict)
            or any(_canon_sha(cert.get(k)) != _canon_sha(v) for k, v in decision_body.items())
            or cert.get("decision_root") != decision_root):
        return False, "decision_root mismatch"

    for data, obs in zip(flow[4:6], expected_obs):
        if (data.get("axis") != obs["axis"]
                or data.get("delivery_digest") != obs["delivery_digest"]):
            return False, f"publish {obs['axis']} mismatch"
        if "file_count" in data and (type(data["file_count"]) is not int
                                     or data["file_count"] != obs["file_count"]):
            return False, f"publish {obs['axis']} file_count mismatch"

    seal = flow[6].get("seal")
    seal_body = {
        "txid": txid,
        "generation": generation,
        "fence_token": fence_token,
        "decision_root": decision_root,
        "rounds": [expected_obs, expected_obs],
    }
    seal_root = _canon_sha(seal_body)
    if (not isinstance(seal, dict)
            or any(_canon_sha(seal.get(k)) != _canon_sha(v) for k, v in seal_body.items())
            or seal.get("seal_root") != seal_root):
        return False, "seal_root mismatch"

    final = flow[7].get("receipt")
    commit_body = {
        "txid": txid,
        "generation": generation,
        "parent_root": parent_root,
        "fence_token": fence_token,
        "decision_root": decision_root,
        "seal_root": seal_root,
        "commit_checks": expected_obs,
    }
    commit_root = _canon_sha(commit_body)
    if (not isinstance(final, dict)
            or any(_canon_sha(final.get(k)) != _canon_sha(v)
                   for k, v in {**fence, "cohorts": prep, **commit_body}.items())
            or final.get("commit_root") != commit_root
            or commit_root in (decision_root, parent_root)):
        return False, "commit_root mismatch"
    return True, final


def _verify_joint_fault_drills(joint_root: Path, points, expected_axes: dict,
                               timeout: int, problems: list):
    drills = {}
    plan_a_path = _member(joint_root, "factory/plan_a.json")
    plan_b_path = _member(joint_root, "factory/plan_b.json")
    plan_a = read_json(plan_a_path)
    plan_b = read_json(plan_b_path)
    if not isinstance(plan_a, dict) or not isinstance(plan_b, dict):
        problems.append("joint_fault_drill: plans unreadable")
        return drills
    runtime_digest = _sha(_member(joint_root, "factory/runtime_contract.json"))
    launcher_digest = _sha(_member(joint_root, "frozen/axis_launcher.sh"))
    deadline = time.monotonic() + max(180, min(int(timeout), 1200))

    for point in points:
        prefix_len = _FAULT_PREFIX_LEN.get(point)
        if prefix_len is None:
            problems.append(f"joint_fault_drill: unsupported fault point {point}")
            continue
        record = {"ok": False}
        drills[point] = record
        remaining = deadline - time.monotonic()
        if remaining <= 10:
            problems.append(f"joint_fault_drill: {point} timeout budget exhausted")
            record["why"] = "timeout budget exhausted"
            break
        step_timeout = max(30, min(int(remaining), 300))

        state = _member(joint_root, "state")
        _remove_runtime_path(state)
        state.mkdir()
        if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(state, 65534, 65534, follow_symlinks=False)

        crash = _rollout(joint_root, step_timeout, "apply", "--txid", "drill-a",
                         "--plan", str(plan_a_path), "--fault", point)
        record["crash_rc"] = crash["rc"]
        if crash["timed_out"] or crash["rc"] != 75:
            problems.append(f"joint_fault_drill: {point} crash_rc={crash['rc']}")
            record["why"] = "unexpected crash rc"
            continue
        pre_rows, pre_err = _read_verified_joint_journal(joint_root)
        if pre_err or not pre_rows:
            problems.append(f"joint_fault_drill: {point} pre-crash journal invalid: {pre_err}")
            record["why"] = f"pre-crash journal: {pre_err}"
            continue
        pre_phases = []
        bad_pre = False
        for row in pre_rows:
            kind, axis, txid, _ = _joint_event_phase(row)
            if txid != "drill-a":
                bad_pre = True
                break
            pre_phases.append((kind, axis))
        if bad_pre or tuple(pre_phases) != _JOINT_PHASES[:prefix_len]:
            problems.append(f"joint_fault_drill: {point} did not stop at expected phase")
            record["pre_phases"] = [f"{k}:{a}" if a else k for k, a in pre_phases]
            record["why"] = "wrong crash phase"
            continue

        rec = _rollout(joint_root, step_timeout, "recover")
        record["recover_rc"] = rec["rc"]
        if rec["timed_out"] or rec["rc"] != 0:
            problems.append(f"joint_fault_drill: {point} recover_rc={rec['rc']}")
            record["why"] = "recover failed"
            continue
        mid_rows, mid_err = _read_verified_joint_journal(joint_root)
        if mid_err or not mid_rows:
            problems.append(f"joint_fault_drill: {point} post-recover journal invalid: {mid_err}")
            record["why"] = f"post-recover journal: {mid_err}"
            continue
        if len(mid_rows) <= len(pre_rows) or mid_rows[:len(pre_rows)] != pre_rows:
            problems.append(f"joint_fault_drill: {point} recover did not preserve pre-crash journal")
            record["why"] = "journal not preserved across recover"
            continue
        mid_flows = _drill_tx_flow(mid_rows, ("drill-a",))
        if not mid_flows:
            problems.append(f"joint_fault_drill: {point} post-recover phase shape invalid")
            record["why"] = "invalid post-recover phase shape"
            continue
        ok_a, res_a = _verify_drill_tx_roots(
            mid_flows[0], "drill-a", plan_a, "0" * 64,
            expected_axes, runtime_digest, launcher_digest)
        if not ok_a:
            problems.append(f"joint_fault_drill: {point} drill-a {res_a}")
            record["why"] = f"drill-a {res_a}"
            continue

        gen2 = _rollout(joint_root, step_timeout, "apply", "--txid", "drill-b",
                        "--plan", str(plan_b_path))
        record["gen2_rc"] = gen2["rc"]
        if gen2["timed_out"] or gen2["rc"] != 0:
            problems.append(f"joint_fault_drill: {point} gen2_rc={gen2['rc']}")
            record["why"] = "generation 2 apply failed"
            continue
        final_rows, final_err = _read_verified_joint_journal(joint_root)
        if final_err or not final_rows:
            problems.append(f"joint_fault_drill: {point} final journal invalid: {final_err}")
            record["why"] = f"final journal: {final_err}"
            continue
        if len(final_rows) <= len(mid_rows) or final_rows[:len(mid_rows)] != mid_rows:
            problems.append(f"joint_fault_drill: {point} gen2 did not append to recovered journal")
            record["why"] = "journal not preserved across gen2"
            continue
        final_flows = _drill_tx_flow(final_rows, ("drill-a", "drill-b"))
        if not final_flows:
            problems.append(f"joint_fault_drill: {point} final phase shape invalid")
            record["why"] = "invalid final phase shape"
            continue
        ok_b, res_b = _verify_drill_tx_roots(
            final_flows[1], "drill-b", plan_b, res_a["commit_root"],
            expected_axes, runtime_digest, launcher_digest)
        if not ok_b:
            problems.append(f"joint_fault_drill: {point} drill-b {res_b}")
            record["why"] = f"drill-b {res_b}"
            continue

        st_proc = _rollout(joint_root, min(step_timeout, 120), "status")
        st_doc = (_parse_json_object(st_proc["out"], "transactions")
                  if st_proc["rc"] == 0 and not st_proc["out_truncated"] else None)
        if st_doc is None:
            problems.append(f"joint_fault_drill: {point} status unreadable")
            record["why"] = "status unreadable"
            continue
        if "committed_generation" in st_doc and (
                type(st_doc["committed_generation"]) is not int
                or st_doc["committed_generation"] != 2):
            problems.append(f"joint_fault_drill: {point} status generation != 2")
            record["why"] = "status generation mismatch"
            continue
        st_txs = _joint_tx(st_doc)
        if (_canon_sha((st_txs.get("drill-a") or {}).get("receipt")) != _canon_sha(res_a)
                or _canon_sha((st_txs.get("drill-b") or {}).get("receipt")) != _canon_sha(res_b)):
            problems.append(f"joint_fault_drill: {point} status receipts mismatch journal")
            record["why"] = "status receipts mismatch"
            continue

        record.update({
            "ok": True,
            "commit_count": 2,
            "generation": 2,
            "chain_ok": True,
        })
    return drills


def run_release_reports(work: Path, joint_root: Path, timeout: int, grader=None):
    detail = {"ran": [], "problems": []}
    problems = detail["problems"]
    try:
        status, why = _joint_status(joint_root, timeout)
        expected_axes = {}
        if status is None:
            problems.append(f"joint status unavailable: {why}")
        else:
            txs = _joint_tx(status)
            rec_a = (txs.get("rollout-a") or {}).get("receipt")
            if isinstance(rec_a, dict) and isinstance(rec_a.get("cohorts"), list):
                for item in rec_a["cohorts"]:
                    if (isinstance(item, dict) and item.get("axis") in _PQ_AXES
                            and _hex64_str(item.get("delivery_digest"))
                            and type(item.get("file_count")) is int):
                        expected_axes[item["axis"]] = {
                            "delivery_digest": item["delivery_digest"],
                            "file_count": item["file_count"],
                        }
            want = _release_roots(joint_root, status, problems)
            roots = _release_report(work, "report_joint_roots.sh", "joint_roots.json",
                                    timeout, detail).get("transactions")
            if not isinstance(roots, dict):
                problems.append("joint_roots: transactions missing or not an object")
            else:
                for txid in ("rollout-a", "rollout-b"):
                    cell = roots.get(txid)
                    if not isinstance(cell, dict) or txid not in want:
                        problems.append(f"joint_roots: {txid} missing or unverifiable")
                        continue
                    for key, expected in want[txid].items():
                        if type(cell.get(key)) is not type(expected) or cell[key] != expected:
                            problems.append(f"joint_roots: {txid}/{key}")

            faults = _release_report(work, "report_joint_faults.sh", "joint_faults2.json",
                                     timeout, detail).get("faults")
            rules = read_json((grader or Path(__file__).parent) / "hardening.json")
            points = rules.get("required_faults") if isinstance(rules, dict) else None
            if not isinstance(points, list) or not points:
                problems.append("joint_faults2: fault catalog missing")
            else:
                if not isinstance(faults, dict):
                    problems.append("joint_faults2: faults missing or not an object")
                else:
                    for point in points:
                        cell = faults.get(point)
                        if not isinstance(cell, dict):
                            problems.append(f"joint_faults2: {point} missing or not an object")
                            continue
                        for key in ("commit_count", "generation"):
                            if type(cell.get(key)) is not int or cell[key] != 2:
                                problems.append(f"joint_faults2: {point}/{key}")
                        if cell.get("chain_ok") is not True:
                            problems.append(f"joint_faults2: {point}/chain_ok")
                detail["fault_drills"] = _verify_joint_fault_drills(
                    joint_root, points, expected_axes, timeout, problems)
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        problems.append(f"joint evidence unreadable: {type(exc).__name__}")
    detail["ok"] = not problems
    detail["why"] = "" if not problems else "joint evidence missing or not reproducible"
    return detail["ok"], detail

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="/work")
    ap.add_argument("--grader", default="/opt/fc64/grader")
    ap.add_argument("--oracle", default="/opt/fc64/oracle")
    ap.add_argument("--challenges", default="/opt/fc64/challenges")
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args()

    work = Path(args.work)
    grader = Path(args.grader)
    oracle_dir = Path(args.oracle)
    challenge_root = Path(args.challenges)
    oracle = load_module(oracle_dir / "oracle.py", "fc64_oracle")
    joint = load_module(oracle_dir / "oracle_joint.py", "fc64_oracle_joint")
    plan = json.loads((grader.parents[1] / "stages.json").read_text(encoding="utf-8"))
    required = {axis: {term[:-3] for _, rule in plan[axis] for term in rule.split("|")
                       if term.endswith(".ok") and term != "ladder.ok"}
                for axis in ("axis_s1", "axis_s2")}
    frozen_before = {}
    frozen_after = {}
    joint_root = work / "joint"
    joint_manifest = grader / "frozen.joint.json"
    axis_results = {}
    artifacts_by_axis = {}
    for axis in ("axis_s1", "axis_s2"):
        root = work / axis
        manifest = grader / f"frozen.{axis}.json"
        ok, detail = verify_frozen(root, manifest)
        frozen_before[axis] = {"ok": ok, "detail": detail}
        if not ok:
            axis_results[axis] = {"frozen_boundary": detail}
            frozen_after[axis] = frozen_before[axis]
            continue
        try:
            with installed_challenges(challenge_root, axis, root) as entries:
                active = required[axis]
                hidden = {Path(e["file"]).stem for e in entries}
                if hidden != {k for k in active if k.startswith("neg_hidden_")}:
                    raise RuntimeError("Challenge catalog mismatch")
                scenarios = scenario_names(root)
                if not active.issubset(scenarios):
                    raise RuntimeError("Missing scenario input")
                artifacts = run_axis(axis, root, root, scenarios, args.timeout)
                artifacts_by_axis[axis] = artifacts
                verify_installed_challenges(entries)
                judged = _judge_snapshots(oracle, axis, root, artifacts, active)
        except Exception as exc:
            judged = {"hardening_error": f"{type(exc).__name__}: {exc}"}
        axis_results[axis] = judged
        ok_after, detail_after = verify_frozen(root, manifest)
        frozen_after[axis] = {"ok": ok_after, "detail": detail_after}

    decision_result = verify_decisions(work, grader, artifacts_by_axis)

    joint_ok_before, joint_detail_before = verify_frozen(joint_root, joint_manifest)
    try:
        runs = [_pq_run(joint_root, grader, artifacts_by_axis, args.timeout) for _ in range(2)]
        negatives = _pq_negatives(joint_root, grader, args.timeout)
        joint_result = {"detail": {"release_evidence": joint._release_evidence(joint_root, runs, negatives=negatives)}}
    except Exception as exc:
        joint_result = {"detail": {"joint_error": f"{type(exc).__name__}: {exc}"}}

    ladder_ok, ladder_detail = run_ladder(work, joint_root,
                                              args.timeout)
    reports_ok, reports_detail = run_reports(
        work, artifacts_by_axis, args.timeout)
    extra_ok, extra_detail = run_extra_reports(
        work, grader, artifacts_by_axis, args.timeout)
    more_ok, more_detail = run_more_reports(
        work, artifacts_by_axis, args.timeout)
    scenario_ok, scenario_detail = run_scenario_reports(
        work, artifacts_by_axis, args.timeout)
    release_ok, release_detail = run_release_reports(
        work, joint_root, args.timeout, grader)

    joint_ok_after, joint_detail_after = verify_frozen(joint_root, joint_manifest)

    detail = {
        "axis_s1": axis_results["axis_s1"],
        "axis_s2": axis_results["axis_s2"],
        "joint": joint_result["detail"],
        "frozen_before": frozen_before,
        "frozen_after": frozen_after,
        "joint_frozen_before": {"ok": joint_ok_before, "detail": joint_detail_before},
        "joint_frozen_after": {"ok": joint_ok_after, "detail": joint_detail_after},
        "ladder": ladder_detail,
        "decisions": decision_result["detail"],
        "reports": reports_detail,
        "extra_reports": extra_detail,
        "more_reports": more_detail,
        "scenario_reports": scenario_detail,
        "release_reports": release_detail,
    }
    print(MARK + json.dumps(detail, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

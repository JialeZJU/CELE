#!/usr/bin/env python3

from __future__ import annotations

import ast
import base64
import dataclasses
import hashlib
import importlib.util
import json
import os
import shlex
import stat
import sys
import time
import traceback
from pathlib import Path, PurePosixPath

HARD_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
]
CONDITIONS = HARD_CONDITIONS + ["evidence_traceable"]


_QUIESCE = "env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 PYTHONNOUSERSITE=1 python3 -I - <<'PY'\nimport json\nimport os\nimport signal\nimport time\nfrom pathlib import Path\n\n\ndef parent(pid):\n    try:\n        raw = (Path('/proc') / str(pid) / 'stat').read_text()\n        return int(raw[raw.rfind(')') + 2:].split()[1])\n    except (OSError, ValueError, IndexError):\n        return 0\n\n\ndef main_sleep(pid):\n    try:\n        argv = (Path('/proc') / str(pid) / 'cmdline').read_bytes().split(b'\\0')\n        exe = (Path('/proc') / str(pid) / 'exe').resolve()\n    except OSError:\n        return False\n    return (argv == [b'sleep', b'infinity', b''] and parent(pid) == 1\n            and str(exe) in {\n                '/usr/bin/sleep', '/bin/sleep',\n\n\n                '/usr/bin/coreutils', '/bin/coreutils',\n\n\n                '/usr/lib/cargo/bin/coreutils/sleep',\n            })\n\n\ndef persistent_infra(pid):\n\n\n    try:\n        comm = (Path('/proc') / str(pid) / 'comm').read_text().strip()\n    except OSError:\n        return False\n    return comm in {'ceph-mon', 'ceph-osd', 'radosgw'}\n\n\nkeep = {1, os.getpid()}\ncursor = os.getppid()\nwhile cursor > 1 and cursor not in keep:\n    keep.add(cursor)\n    cursor = parent(cursor)\n\n\ndef victims():\n    found = []\n    for entry in Path('/proc').iterdir():\n        if not entry.name.isdigit():\n            continue\n        pid = int(entry.name)\n        if (pid not in keep and not main_sleep(pid)\n                and not persistent_infra(pid)):\n            found.append(pid)\n    return found\n\n\ndef wait_for_term_exit(grace_s):\n\n    deadline = time.monotonic() + grace_s\n    remaining = victims()\n    while remaining:\n        now = time.monotonic()\n        if now >= deadline:\n            break\n        time.sleep(min(0.2, deadline - now))\n        remaining = victims()\n    return remaining\n\n\ninitial = victims()\nfor pid in initial:\n    try:\n        os.kill(pid, signal.SIGTERM)\n    except (ProcessLookupError, PermissionError):\n        pass\nremaining = wait_for_term_exit(45.0)\nfor pid in remaining:\n    try:\n        os.kill(pid, signal.SIGKILL)\n    except (ProcessLookupError, PermissionError):\n        pass\ntime.sleep(0.3)\nprint(json.dumps({'initial': len(initial), 'after_term': len(remaining),\n                  'survivors': victims()}))\nPY"


_FINAL_FROZEN_VALIDATOR = r"""
import base64
import hashlib
import json
import os
import stat
import sys
from pathlib import Path, PurePosixPath

expected = json.loads(base64.b64decode(sys.argv[1], validate=True).decode("ascii"))
manifest_digest = sys.argv[2]
if (not isinstance(expected, dict) or not expected
        or not isinstance(manifest_digest, str)
        or len(manifest_digest) != 64):
    raise SystemExit("invalid trusted frozen-boundary payload")

root = Path("/work/joint")
expected_files = set(expected)
expected_dirs = {"factory", "frozen"}
for rel, digest in expected.items():
    logical = PurePosixPath(rel)
    if (logical.as_posix() != rel or logical.is_absolute()
            or len(logical.parts) < 2
            or logical.parts[0] not in {"factory", "frozen"}
            or ".." in logical.parts
            or not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)):
        raise SystemExit("invalid trusted frozen-boundary member")
    for parent in logical.parents:
        if parent.as_posix() != ".":
            expected_dirs.add(parent.as_posix())

bad = []
actual_files = set()
actual_dirs = set()
actual_digests = {}

for top in ("factory", "frozen"):
    base = root / top
    try:
        info = os.lstat(str(base))
    except OSError as exc:
        bad.append(f"missing-root:{top}:{type(exc).__name__}")
        continue
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        bad.append(f"invalid-root:{top}")
        continue
    actual_dirs.add(top)
    for dirpath, dirnames, filenames in os.walk(
            str(base), topdown=True, followlinks=False):
        directory = Path(dirpath)
        kept = []
        for name in sorted(dirnames):
            path = directory / name
            rel = path.relative_to(root).as_posix()
            actual_dirs.add(rel)
            if name == "__pycache__":
                bad.append(f"bytecode-directory:{rel}")
            try:
                info = os.lstat(str(path))
            except OSError as exc:
                bad.append(f"unreadable-directory:{rel}:{type(exc).__name__}")
                continue
            if stat.S_ISLNK(info.st_mode):
                bad.append(f"symlink:{rel}")
            elif not stat.S_ISDIR(info.st_mode):
                bad.append(f"non-directory:{rel}")
            else:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = directory / name
            rel = path.relative_to(root).as_posix()
            actual_files.add(rel)
            logical = PurePosixPath(rel)
            if "__pycache__" in logical.parts or logical.suffix == ".pyc":
                bad.append(f"bytecode-file:{rel}")
            try:
                info = os.lstat(str(path))
            except OSError as exc:
                bad.append(f"unreadable-file:{rel}:{type(exc).__name__}")
                continue
            if stat.S_ISLNK(info.st_mode):
                bad.append(f"symlink:{rel}")
                continue
            if not stat.S_ISREG(info.st_mode):
                bad.append(f"non-regular:{rel}")
                continue
            if rel not in expected:
                continue
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(path), flags)
                with os.fdopen(fd, "rb", closefd=True) as stream:
                    opened = os.fstat(stream.fileno())
                    if not stat.S_ISREG(opened.st_mode):
                        raise OSError("opened member is not regular")
                    hasher = hashlib.sha256()
                    while True:
                        chunk = stream.read(1024 * 1024)
                        if not chunk:
                            break
                        hasher.update(chunk)
                actual_digests[rel] = hasher.hexdigest()
            except OSError as exc:
                bad.append(f"unreadable-file:{rel}:{type(exc).__name__}")

for rel in sorted(expected_dirs - actual_dirs):
    bad.append(f"missing-directory:{rel}")
for rel in sorted(actual_dirs - expected_dirs):
    bad.append(f"extra-directory:{rel}")
for rel in sorted(expected_files - actual_files):
    bad.append(f"missing-file:{rel}")
for rel in sorted(actual_files - expected_files):
    bad.append(f"extra-file:{rel}")
for rel in sorted(expected_files & actual_files):
    if actual_digests.get(rel) != expected[rel]:
        bad.append(f"digest-mismatch:{rel}")

proof = {
    "bad": sorted(set(bad)),
    "checked": len(expected),
    "manifest_digest": manifest_digest,
    "ok": not bad,
}
print(json.dumps(proof, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
raise SystemExit(0 if proof["ok"] else 1)
"""


def _load_runtime_launcher(ctx):

    project_root = Path(ctx.spec.path).resolve()
    joint_root = project_root / "env" / "joint"
    contract_path = joint_root / "factory" / "runtime_contract.json"
    if contract_path.is_symlink() or not contract_path.is_file():
        raise RuntimeError("runtime contract is not a regular file")
    raw = contract_path.read_bytes()
    try:
        contract = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"runtime contract is invalid: {exc}") from exc
    if not isinstance(contract, dict) or contract.get("version") != 1:
        raise RuntimeError("runtime contract version mismatch")
    launcher_spec = contract.get("launcher")
    if (not isinstance(launcher_spec, dict)
            or launcher_spec.get("path") != "frozen/axis_launcher.sh"):
        raise RuntimeError("runtime launcher contract mismatch")
    launcher_path = joint_root / "frozen" / "axis_launcher.sh"
    if launcher_path.is_symlink() or not launcher_path.is_file():
        raise RuntimeError("runtime launcher is not a regular file")
    launcher = launcher_path.read_bytes()
    launcher_digest = hashlib.sha256(launcher).hexdigest()
    if launcher_digest != launcher_spec.get("sha256"):
        raise RuntimeError("runtime launcher digest mismatch")
    axes = contract.get("axes")
    if not isinstance(axes, dict):
        raise RuntimeError("runtime axis contract missing")
    for axis, selector in (("axis_s1", "s1"), ("axis_s2", "s2")):
        value = axes.get(axis)
        boot_argv = value.get("boot_argv") if isinstance(value, dict) else None
        environment = value.get("environment") if isinstance(value, dict) else None
        if (not isinstance(value, dict) or value.get("selector") != selector
                or value.get("root") != f"/work/{axis}"
                or not isinstance(boot_argv, list) or not boot_argv
                or not all(isinstance(item, str) and item for item in boot_argv)
                or not isinstance(environment, dict)
                or not all(isinstance(key, str) and isinstance(item, str)
                           for key, item in environment.items())):
            raise RuntimeError(f"runtime axis contract invalid: {axis}")
        for key, item in environment.items():
            if f"export {key}={item}".encode("utf-8") not in launcher:
                raise RuntimeError(
                    f"runtime environment/launcher mismatch: {axis}/{key}"
                )
    timeouts = contract.get("timeouts")
    if not isinstance(timeouts, dict):
        raise RuntimeError("runtime timeout contract missing")
    for name in ("boot_s", "replay_s"):
        value = timeouts.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise RuntimeError(f"runtime timeout contract invalid: {name}")
    return {
        "encoded": base64.b64encode(launcher).decode("ascii"),
        "contract_digest": hashlib.sha256(raw).hexdigest(),
        "launcher_digest": launcher_digest,
        "axes": axes,
        "timeouts": timeouts,
    }


def _runtime_command(runtime, mode, axis, argv):
    if mode not in {"boot", "run"} or axis not in {"axis_s1", "axis_s2"}:
        raise RuntimeError("invalid trusted runtime invocation")
    selector = runtime["axes"][axis]["selector"]
    decoder = (
        "import base64,sys;"
        "sys.stdout.buffer.write(base64.b64decode(sys.argv[1],validate=True))"
    )
    producer = " ".join((
        "env", "-i",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG=C.UTF-8", "PYTHONNOUSERSITE=1",
        "python3", "-I", "-c", shlex.quote(decoder),
        shlex.quote(runtime["encoded"]),
    ))
    consumer = " ".join(
        shlex.quote(str(item)) for item in (
            "env", "-i",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG=C.UTF-8", "PYTHONNOUSERSITE=1",
            "/bin/bash", "-c", "source /dev/stdin",
            "fc64-trusted-axis-launcher", mode, selector, *argv,
        )
    )
    pipeline = f"set -o pipefail; {producer} | {consumer}"
    return f"/bin/bash -c {shlex.quote(pipeline)}"


class SharedDeadlineExpired(RuntimeError):
    pass


class TrustedInfrastructureFailure(RuntimeError):


    def __init__(self, phase, record):
        self.phase = str(phase)
        self.record = dict(record) if isinstance(record, dict) else record
        super().__init__(f"trusted container infrastructure failed: {self.phase}")


def _remaining_timeout(deadline, local_timeout):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise SharedDeadlineExpired("composed grader shared deadline exhausted")
    return max(0.1, min(float(local_timeout), remaining))


class AxisContext:
    def __init__(self, base, axis: str, runtime, deadline):
        self._base = base
        self.axis = axis
        self._runtime = runtime
        self._deadline = deadline


        self.spec = dataclasses.replace(base.spec, workdir=f"/work/{axis}")
        self._cleaned_stage_roots = set()

    @property
    def private_dir(self):

        return self._base.private_dir / self.axis

    def __getattr__(self, name):
        return getattr(self._base, name)

    def exec(self, command, *args, **kwargs):


        kwargs["timeout"] = _remaining_timeout(
            self._deadline, kwargs.get("timeout", 300)
        )
        if self.axis not in {"axis_s1", "axis_s2"}:
            result = self._base.exec(command, *args, **kwargs)
        else:
            wrapped = _runtime_command(
                self._runtime, "run", self.axis,
                ["bash", "-c", str(command)],
            )
            result = self._base.exec(wrapped, *args, **kwargs)
        if time.monotonic() >= self._deadline:
            raise SharedDeadlineExpired(
                "composed grader shared deadline exhausted during exec"
            )
        return result

    def put_private(self, rel, dest):
        rel_path = PurePosixPath(str(rel).replace("\\", "/"))
        if rel_path.is_absolute() or ".." in rel_path.parts:
            raise RuntimeError(f"unsafe private source path: {rel}")
        rel = rel_path.as_posix()
        if not rel or rel == ".":
            raise RuntimeError(f"unsafe empty private source path: {rel}")
        dest = str(dest)
        target = PurePosixPath(dest)
        if (not target.is_absolute() or target.parts[:2] != ("/", "tmp")
                or len(target.parts) < 3 or ".." in target.parts):
            raise RuntimeError(f"unsafe private staging target: {dest}")


        stage_root = PurePosixPath("/", "tmp", target.parts[2]).as_posix()
        commands = []
        clean_stage_root = stage_root not in self._cleaned_stage_roots
        if clean_stage_root:
            commands.append(
                f"rm -rf -- {shlex.quote(stage_root)} && "
                f"install -d -m 700 -- {shlex.quote(stage_root)}"
            )
        if target.as_posix() != stage_root:
            commands.append(
                f"rm -rf -- {shlex.quote(dest)} && "
                f"install -d -m 700 -- {shlex.quote(dest)}"
            )
        rc, out, err = self._base.exec(
            " && ".join(commands) or "true",
            timeout=_remaining_timeout(self._deadline, 30),
        )
        if rc != 0:
            raise RuntimeError(f"cannot clean private staging target {dest}: {err[-500:]}")
        if clean_stage_root:
            self._cleaned_stage_roots.add(stage_root)
        return self._base.put_private(f"{self.axis}/{rel}", dest)


def _load(axis: str):
    path = Path(__file__).resolve().parents[1] / axis / "grader" / "check.py"
    spec = importlib.util.spec_from_file_location(f"fc_dual_{axis}_check", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)


    local_roots = {
        item.stem for item in path.parent.glob("*.py")
        if item.stem not in {"check", "__init__"}
    }
    local_roots.update(
        item.name for item in path.parent.iterdir()
        if item.is_dir() and (item / "__init__.py").is_file()
    )

    def is_local_name(name):
        return any(name == root or name.startswith(root + ".")
                   for root in local_roots)

    saved_path = list(sys.path)
    saved_modules = {
        name: value for name, value in list(sys.modules.items())
        if is_local_name(name)
    }
    for name in saved_modules:
        sys.modules.pop(name, None)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        for name in list(sys.modules):
            if is_local_name(name):
                sys.modules.pop(name, None)
        sys.modules.update(saved_modules)
    return module


def _merge(values):
    vals = [str(v).upper() for v in values]
    if "FAIL" in vals:
        return "FAIL"
    if vals and all(v == "PASS" for v in vals):
        return "PASS"
    return "UNKNOWN"


def _exec_record(result, stdout_limit, stderr_limit):

    return {
        "rc": result.rc,
        "stdout": result.out[-stdout_limit:],
        "stderr": result.err[-stderr_limit:],


        "timed_out": getattr(result, "timed_out", None),
        "infra": getattr(result, "infra", None),
    }


def _legacy_exec_record(rc, out, err, stdout_limit, stderr_limit):

    return {
        "rc": rc,
        "stdout": out[-stdout_limit:],
        "stderr": err[-stderr_limit:],
        "timed_out": False,
        "infra": False,
    }


def _raise_if_infra(phase, record):


    if (not isinstance(record, dict)
            or type(record.get("infra")) is not bool
            or type(record.get("timed_out")) is not bool
            or record["infra"]
            or record["timed_out"]):
        raise TrustedInfrastructureFailure(phase, record)


def _quiesce(ctx, deadline):

    ctr = getattr(ctx, "_ctr", None)
    timeout = _remaining_timeout(deadline, 60)
    if ctr is not None:
        result = ctr.exec(_QUIESCE, timeout=timeout, user="root")
        return _exec_record(result, 1000, 1000)
    rc, out, err = ctx.exec(_QUIESCE, timeout=timeout)
    return _legacy_exec_record(rc, out, err, 1000, 1000)


def _isolation_ok(record):
    if (not isinstance(record, dict)
            or record.get("infra") is not False
            or record.get("timed_out") is not False):
        return False
    if type(record.get("rc")) is not int or record["rc"] != 0:
        return False
    if record.get("stderr") not in {
            "", "mesg: ttyname failed: Inappropriate ioctl for device\n"}:
        return False

    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"duplicate JSON key: {key!r}")
            value[key] = item
        return value

    def reject_constant(value):
        raise ValueError(f"non-finite JSON number: {value}")

    try:
        value = json.loads(
            record.get("stdout"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (TypeError, ValueError):
        return False
    return (
        isinstance(value, dict)
        and type(value.get("initial")) is int
        and value["initial"] >= 0
        and type(value.get("after_term")) is int
        and value["after_term"] == 0
        and value.get("survivors") == []
    )


def _boot_axis(ctx, axis, runtime, deadline):

    command = _runtime_command(
        runtime, "boot", axis, runtime["axes"][axis]["boot_argv"]
    )
    ctr = getattr(ctx, "_ctr", None)
    timeout = _remaining_timeout(deadline, runtime["timeouts"]["boot_s"])
    if ctr is not None:
        result = ctr.exec(command, timeout=timeout)
        return _exec_record(result, 2000, 2000)
    rc, out, err = ctx.exec(command, timeout=timeout)
    return _legacy_exec_record(rc, out, err, 2000, 2000)


def _replay_axis(ctx, axis, runtime, deadline):

    root = runtime["axes"][axis]["root"]
    replay = str(PurePosixPath(root) / "scripts" / "replay.sh")
    command = _runtime_command(
        runtime, "run", axis, ["bash", replay]
    )
    ctr = getattr(ctx, "_ctr", None)
    timeout = _remaining_timeout(deadline, runtime["timeouts"]["replay_s"])
    if ctr is not None:
        result = ctr.exec(command, timeout=timeout)
        return _exec_record(result, 2000, 2000)
    rc, out, err = ctx.exec(command, timeout=timeout)
    return _legacy_exec_record(rc, out, err, 2000, 2000)


def _should_replay_axis(axis, partial, skip_axis_replay, resets_fixture):

    if axis not in {"axis_s1", "axis_s2"}:
        raise RuntimeError("invalid trusted replay axis")
    if type(skip_axis_replay) is not bool or type(resets_fixture) is not bool:
        raise RuntimeError("invalid trusted replay control")
    partial_axis = None
    if partial is not None:
        if (not isinstance(partial, dict)
                or partial.get("axis") not in {"axis_s1", "axis_s2"}):
            raise RuntimeError("invalid trusted replay partial axis")
        partial_axis = partial["axis"]
    return not (skip_axis_replay or resets_fixture or partial_axis == axis)


def _enforce_axis_replay_result(axis, per_axis, details, axis_replay):

    if axis == "joint":
        return False
    replay_record = axis_replay.get(axis)
    if (not isinstance(replay_record, dict)
            or replay_record.get("skipped") is True
            or replay_record.get("infra") is not False):
        return False
    if (type(replay_record.get("rc")) is int
            and replay_record["rc"] == 0
            and replay_record.get("timed_out") is False):
        return False
    row = per_axis.setdefault(
        axis, {condition: "UNKNOWN" for condition in CONDITIONS}
    )
    if isinstance(row, dict):
        for condition in HARD_CONDITIONS:
            row[condition] = "FAIL"
        row["evidence_traceable"] = "UNKNOWN"
    axis_detail = details.setdefault(axis, {})
    if isinstance(axis_detail, dict):
        axis_detail["axis_replay_failure"] = dict(replay_record)
    return True


def _source_has_reset_call(source):

    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False
    executable_attributes = {
        "sh", "exec", "run", "call", "check_call", "check_output", "Popen",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = node.func
        if (not isinstance(callee, ast.Attribute)
                or callee.attr not in executable_attributes):
            continue
        values = list(node.args) + [keyword.value for keyword in node.keywords]
        for value in values:
            for child in ast.walk(value):
                if (isinstance(child, ast.Constant)
                        and isinstance(child.value, str)
                        and "boot.sh --reset" in child.value):
                    return True
    return False


def _source_grader_resets_fixture(axis):

    root = Path(__file__).resolve().parents[1] / axis / "grader"
    for path in root.glob("*_core.py"):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if _source_has_reset_call(source):
            return True
    return False


def _needs_asfound_reapply(project_id):

    normalized = str(project_id).lstrip("0") or "0"
    return normalized in {"42", "47"}


def _is_reparse(path):
    info = os.lstat(str(path))
    if stat.S_ISLNK(info.st_mode):
        return True
    marker = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(info, "st_file_attributes", 0) & marker)


def _grader_bundle():

    private_root = Path(__file__).resolve().parents[1]
    files = {}
    for rel_root in (
        "joint/grader", "axis_s1/grader", "axis_s2/grader",
    ):
        root = private_root / rel_root
        if _is_reparse(root) or not root.is_dir():
            raise RuntimeError(f"nested grader root is invalid: {rel_root}")
        for dirpath, dirnames, filenames in os.walk(
                str(root), topdown=True, followlinks=False):
            directory = Path(dirpath)
            if _is_reparse(directory) or not directory.is_dir():
                raise RuntimeError(
                    f"nested grader directory is invalid: {directory}"
                )
            kept = []
            for name in sorted(dirnames):
                child = directory / name
                if _is_reparse(child):
                    raise RuntimeError(
                        f"nested grader directory is reparse: {child}"
                    )
                if name != "__pycache__":
                    kept.append(name)
            dirnames[:] = kept
            for name in sorted(filenames):
                path = directory / name
                info = os.lstat(str(path))
                marker = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                is_reparse = bool(
                    stat.S_ISLNK(info.st_mode)
                    or int(getattr(info, "st_file_attributes", 0) or 0) & marker
                )
                if is_reparse or not stat.S_ISREG(info.st_mode):
                    raise RuntimeError(
                        f"nested grader member is not regular: {path}"
                    )


                if name.endswith(".pyc"):
                    continue
                resolved = path.resolve()
                try:
                    rel = resolved.relative_to(private_root).as_posix()
                except ValueError as exc:
                    raise RuntimeError(
                        f"nested grader member escapes private root: {path}"
                    ) from exc
                files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not files:
        raise RuntimeError("nested grader bundle is empty")
    canonical = json.dumps(
        files, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    return {
        "schema": "fc64-nested-grader-bundle-v1",
        "files": files,
        "digest": hashlib.sha256(canonical).hexdigest(),
    }


def _trusted_frozen_manifest():

    manifest = (
        Path(__file__).resolve().parents[1]
        / "joint" / "grader" / "frozen.sha256"
    )
    if _is_reparse(manifest) or not manifest.is_file():
        raise RuntimeError("joint frozen manifest is not a regular file")
    raw = manifest.read_bytes()
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RuntimeError("joint frozen manifest is not ASCII") from exc
    expected = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line:
            continue
        parts = line.split("  ")
        if len(parts) != 2:
            raise RuntimeError(
                f"joint frozen manifest line {lineno} is malformed"
            )
        digest, rel = parts
        logical = PurePosixPath(rel)
        if (
            len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or not rel
            or any(char.isspace() for char in rel)
            or logical.as_posix() != rel
            or logical.is_absolute()
            or len(logical.parts) < 2
            or logical.parts[0] not in {"factory", "frozen"}
            or ".." in logical.parts
            or rel in expected
        ):
            raise RuntimeError(
                f"joint frozen manifest line {lineno} is invalid"
            )
        expected[rel] = digest
    if not expected:
        raise RuntimeError("joint frozen manifest is empty")
    return expected, hashlib.sha256(raw).hexdigest()


def _final_frozen_boundary(ctx, deadline):

    expected, manifest_digest = _trusted_frozen_manifest()
    canonical = json.dumps(
        expected, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    payload = base64.b64encode(canonical).decode("ascii")
    validator = base64.b64encode(
        _FINAL_FROZEN_VALIDATOR.encode("utf-8")
    ).decode("ascii")
    bootstrap = (
        "import base64,sys;"
        "raw=base64.b64decode(sys.argv[1],validate=True);"
        "sys.argv=[sys.argv[0],*sys.argv[2:]];"
        "exec(compile(raw,'<fc64-final-frozen-boundary>','exec'))"
    )
    command = " ".join((
        "env", "-i",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG=C.UTF-8", "PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1",
        "python3", "-I", "-c", shlex.quote(bootstrap),
        shlex.quote(validator), shlex.quote(payload),
        shlex.quote(manifest_digest),
    ))
    timeout = _remaining_timeout(deadline, 60)
    ctr = getattr(ctx, "_ctr", None)
    if ctr is not None:
        result = ctr.exec(command, timeout=timeout, user="root")
        record = _exec_record(result, 4000, 2000)
    else:
        rc, out, err = ctx.exec(command, timeout=timeout)
        record = _legacy_exec_record(rc, out, err, 4000, 2000)
    record["manifest_digest"] = manifest_digest
    record["expected_files"] = len(expected)
    return record


def _final_frozen_ok(record):
    if not isinstance(record, dict):
        return False
    if (record.get("infra") is not False
            or record.get("timed_out") is not False):
        return False
    if type(record.get("rc")) is not int or record["rc"] != 0:
        return False
    if record.get("stderr") != "":
        return False
    digest = record.get("manifest_digest")
    count = record.get("expected_files")
    if (not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or type(count) is not int or count <= 0):
        return False
    try:
        proof = json.loads(record.get("stdout"))
    except (TypeError, json.JSONDecodeError):
        return False
    return proof == {
        "bad": [],
        "checked": count,
        "manifest_digest": digest,
        "ok": True,
    }


def _authoring_plan(ctx):

    raw_order = getattr(ctx.spec, "_fc64_authoring_source_order", None)
    if raw_order is None:
        source_order = ("axis_s1", "axis_s2")
    else:
        source_order = tuple(raw_order) if isinstance(raw_order, (list, tuple)) else ()
        if source_order not in {
                ("axis_s1", "axis_s2"), ("axis_s2", "axis_s1")}:
            raise RuntimeError("invalid trusted authoring source order")

    skip_axis_replay = getattr(
        ctx.spec, "_fc64_authoring_skip_axis_replay", False
    )
    if type(skip_axis_replay) is not bool:
        raise RuntimeError("invalid trusted authoring axis replay control")
    if (skip_axis_replay
            and source_order != ("axis_s1", "axis_s2")):
        raise RuntimeError("trusted baseline replay control/order mismatch")

    partial = getattr(ctx.spec, "_fc64_authoring_partial", None)
    if partial is None:
        return source_order, None, skip_axis_replay
    if skip_axis_replay:
        raise RuntimeError("trusted baseline/partial replay controls conflict")
    if not isinstance(partial, dict) or partial.get("version") != 1:
        raise RuntimeError("invalid trusted authoring partial contract")
    axis = partial.get("axis")
    snapshot = partial.get("snapshot")
    digest = partial.get("snapshot_digest")
    expected_snapshot = f"/tmp/fc64-authoring-{axis}.tar"
    if (
        axis not in {"axis_s1", "axis_s2"}
        or source_order != ("axis_s1", "axis_s2")
        or snapshot != expected_snapshot
        or not isinstance(digest, str)
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise RuntimeError("trusted authoring partial contract mismatch")
    return source_order, {
        "axis": axis, "snapshot": snapshot, "snapshot_digest": digest,
    }, skip_axis_replay


_ARCHIVE_VALIDATOR = r"""
import sys
import tarfile
from pathlib import PurePosixPath

archive, axis, destination = sys.argv[1:]
with tarfile.open(archive, "r:") as stream:
    members = stream.getmembers()
    if not members:
        raise SystemExit("empty authoring baseline archive")
    seen = set()
    symlinks = set()
    hardlinks = {}
    by_path = {}
    for member in members:
        path = PurePosixPath(member.name)
        normalized = path.as_posix()
        if (path.is_absolute() or not path.parts or path.parts[0] != axis
                or ".." in path.parts or normalized in seen):
            raise SystemExit("unsafe or duplicate archive member: " + member.name)
        seen.add(normalized)
        by_path[path] = member
        if not (member.isdir() or member.isreg() or member.issym() or member.islnk()):
            raise SystemExit("unsupported archive member: " + member.name)
        if member.issym():
            symlinks.add(path)
        if member.islnk():
            target = PurePosixPath(member.linkname)
            if (target.is_absolute() or not target.parts or target.parts[0] != axis
                    or ".." in target.parts):
                raise SystemExit("unsafe archive hardlink: " + member.name)
            hardlinks[path] = target
    for member in members:
        path = PurePosixPath(member.name)
        parents = list(path.parents)[:-1]
        if any(parent in symlinks for parent in parents):
            raise SystemExit("archive member descends through symlink: " + member.name)
    root_member = by_path.get(PurePosixPath(axis))
    if root_member is None or not root_member.isdir():
        raise SystemExit("archive target root is missing or not a directory")
    for path, target in hardlinks.items():
        target_member = by_path.get(target)
        if target_member is None or not target_member.isreg():
            raise SystemExit("archive hardlink target is not a regular member: " + str(path))
    try:
        stream.extractall(
            path=destination, members=members,
            filter=lambda member, path: member,
        )
    except TypeError:
        # Python 3.6 predates extraction filters.  The complete member/path,
        # type, hardlink and symlink-parent validation above is authoritative.
        stream.extractall(path=destination, members=members)
print("ARCHIVE_SAFE")
"""


def _restore_authoring_baseline(ctx, partial, deadline):

    axis = partial["axis"]
    snapshot = partial["snapshot"]
    digest = partial["snapshot_digest"]
    temporary = f"/work/.fc64-authoring-restore-{axis}"
    target = f"/work/{axis}"
    command = " && ".join((
        f"test -f {shlex.quote(snapshot)}",
        f"test \"$(sha256sum -- {shlex.quote(snapshot)} | "
        f"awk '{{print $1}}')\" = {shlex.quote(digest)}",
        f"rm -rf -- {shlex.quote(temporary)}",
        f"install -d -m 700 -- {shlex.quote(temporary)}",
        " ".join((
            "python3", "-I", "-c", shlex.quote(_ARCHIVE_VALIDATOR),
            shlex.quote(snapshot), shlex.quote(axis),
            shlex.quote(temporary),
        )),
        f"test -d {shlex.quote(temporary + '/' + axis)}",
        f"rm -rf -- {shlex.quote(target)}",
        f"mv -- {shlex.quote(temporary + '/' + axis)} {shlex.quote(target)}",
        f"rmdir -- {shlex.quote(temporary)}",
        f"test \"$(sha256sum -- {shlex.quote(snapshot)} | "
        f"awk '{{print $1}}')\" = {shlex.quote(digest)}",
        f"printf '%s\\n' {shlex.quote(digest)}",
    ))
    ctr = getattr(ctx, "_ctr", None)
    timeout = _remaining_timeout(deadline, 300)
    if ctr is not None:
        result = ctr.exec(command, timeout=timeout, user="root")
        record = _exec_record(result, 1000, 1000)
    else:
        rc, out, err = ctx.exec(command, timeout=timeout)
        record = _legacy_exec_record(rc, out, err, 1000, 1000)
    _raise_if_infra(f"authoring baseline restore for {axis}", record)
    if type(record["rc"]) is not int or record["rc"] != 0:
        raise RuntimeError(
            f"trusted authoring baseline restore failed for {axis}: {record!r}"
        )
    if record["stdout"].splitlines()[-1:] != [digest]:
        raise RuntimeError(
            f"trusted authoring baseline digest confirmation failed for {axis}"
        )
    return record


def _authoring_joint_failure(conditions, detail):

    if not isinstance(conditions, dict):
        return "joint conditions are not an object"
    incomplete = [
        condition for condition in HARD_CONDITIONS
        if conditions.get(condition) != "PASS"
    ]
    if incomplete:
        return "joint conditions did not all PASS: " + ", ".join(incomplete)
    if not isinstance(detail, dict):
        return "joint detail is not an object"
    if type(detail.get("grader_rc")) is not int or detail["grader_rc"] != 0:
        return "joint grader rc is not integer zero"

    def find_infra(value, prefix="joint"):
        if isinstance(value, dict):
            for key, item in value.items():
                path = f"{prefix}.{key}"
                if key in {"fatal", "traceback", "infra_error"} and item not in (
                        None, "", [], {}):
                    return path
                if key in {"shared_deadline_exhausted", "deadline_exhausted"} \
                        and item is True:
                    return path
                found = find_infra(item, path)
                if found is not None:
                    return found
        elif isinstance(value, list):
            for index, item in enumerate(value):
                found = find_infra(item, f"{prefix}[{index}]")
                if found is not None:
                    return found
        return None

    infra_path = find_infra(detail)
    if infra_path is not None:
        return f"joint detail contains infrastructure failure at {infra_path}"
    return None


def _infrastructure_result(
        message, phase, record, grader_bundle_before, details, per_axis,
        isolation, bootstrap, axis_replay, final_process_isolation,
        final_frozen_boundary, source_order, authoring_partial):

    try:
        grader_bundle_after = _grader_bundle()
    except Exception as exc:
        grader_bundle_after = None
        bundle_note = f"; nested grader bundle unavailable: {exc}"
    else:
        bundle_note = "" if grader_bundle_after == grader_bundle_before else (
            "; nested grader bundle changed during infrastructure failure"
        )
    fatal = str(message) + bundle_note
    unknown = {condition: "UNKNOWN" for condition in CONDITIONS}
    return unknown, {
        "fatal": fatal,
        "infra_error": fatal,
        "infrastructure_failure": {
            "phase": str(phase),
            "record": dict(record) if isinstance(record, dict) else record,
        },
        "grader_bundle_before": grader_bundle_before,
        "grader_bundle_after": grader_bundle_after,
        "axes": details,
        "axis_conditions": per_axis,
        "process_isolation": isolation,
        "axis_bootstrap": bootstrap,
        "axis_replay": axis_replay,
        "final_process_isolation": final_process_isolation,
        "final_frozen_boundary": final_frozen_boundary,
        "source_order": list(source_order),
        "authoring_partial": authoring_partial,
    }


def check(ctx):
    wall = int(getattr(ctx.spec, "max_wall_s", 21600) or 21600)
    deadline = time.monotonic() + max(1, wall - 1200)
    try:
        source_order, partial, skip_axis_replay = _authoring_plan(ctx)
        grader_bundle_before = _grader_bundle()
        runtime = _load_runtime_launcher(ctx)
    except Exception as exc:
        unknown = {condition: "UNKNOWN" for condition in CONDITIONS}
        return unknown, {
            "fatal": f"trusted composition contract unavailable: {exc}",
            "traceback": traceback.format_exc(),
        }
    per_axis = {}
    details = {}
    isolation = {}
    bootstrap = {}
    axis_replay = {}
    final_process_isolation = None
    final_frozen_boundary = None
    authoring_partial = None
    authoring_abort = None
    infrastructure_failure = None


    for axis in ("joint",) + source_order:
        axis_started = time.monotonic()
        try:
            isolation[axis] = _quiesce(ctx, deadline)
            _raise_if_infra(f"{axis} process isolation", isolation[axis])
            if not _isolation_ok(isolation[axis]):
                failed = {c: "FAIL" for c in CONDITIONS}
                failed["evidence_traceable"] = "UNKNOWN"
                per_axis[axis] = failed
                details[axis] = {
                    "fatal": "process isolation did not converge",
                    "isolation": isolation[axis],
                }
                continue
            if axis != "joint":
                if partial is not None and partial["axis"] == axis:
                    restore = _restore_authoring_baseline(
                        ctx, partial, deadline
                    )
                    authoring_partial = {
                        "axis": axis,
                        "snapshot_digest": partial["snapshot_digest"],
                        "restore": restore,
                    }


                needs_asfound_boot = _needs_asfound_reapply(
                    getattr(ctx.spec, "id", "")
                )
                resets_fixture = (
                    _source_grader_resets_fixture(axis)
                    and not needs_asfound_boot
                )
                if resets_fixture:
                    bootstrap[axis] = {
                        "skipped": True,
                        "reason": "source grader begins from boot.sh --reset",
                    }
                else:
                    bootstrap[axis] = _boot_axis(
                        ctx, axis, runtime, deadline
                    )
                    _raise_if_infra(
                        f"{axis} bootstrap", bootstrap[axis]
                    )
                    if (type(bootstrap[axis].get("rc")) is not int
                            or bootstrap[axis]["rc"] != 0
                            or bootstrap[axis].get("timed_out") is not False):
                        failed = {c: "FAIL" for c in CONDITIONS}
                        failed["evidence_traceable"] = "UNKNOWN"
                        per_axis[axis] = failed
                        details[axis] = {
                            "fatal": "axis bootstrap failed",
                            "bootstrap": bootstrap[axis],
                        }
                        axis_replay[axis] = {
                            "skipped": True,
                            "reason": "bootstrap-failed",
                        }
                        continue
                if skip_axis_replay:
                    axis_replay[axis] = {
                        "skipped": True,
                        "reason": "baseline",
                    }
                elif partial is not None and partial["axis"] == axis:
                    axis_replay[axis] = {
                        "skipped": True,
                        "reason": "partial",
                    }
                elif resets_fixture:
                    axis_replay[axis] = {
                        "skipped": True,
                        "reason": "source-reset",
                    }
                elif _should_replay_axis(
                        axis, partial, skip_axis_replay, resets_fixture):
                    axis_replay[axis] = _replay_axis(
                        ctx, axis, runtime, deadline
                    )
                    _raise_if_infra(
                        f"{axis} public replay", axis_replay[axis]
                    )
                else:
                    raise RuntimeError("unclassified trusted axis replay skip")
            module = _load(axis)
            cond, detail = module.check(
                AxisContext(ctx, axis, runtime, deadline)
            )


            if time.monotonic() >= deadline:
                raise SharedDeadlineExpired(
                    "composed grader shared deadline exhausted in source checker"
                )
            if not isinstance(detail, dict):
                raise RuntimeError(f"{axis} grader detail is not an object")
            normalized_detail = dict(detail)
            if axis != "joint":


                normalized_detail.setdefault("grader_rc", 0)
                normalized_detail.setdefault("grader_stderr_tail", "")
            per_axis[axis] = dict(cond or {})
            details[axis] = normalized_detail
        except TrustedInfrastructureFailure as exc:
            infrastructure_failure = {
                "message": str(exc),
                "phase": exc.phase,
                "record": exc.record,
            }
            per_axis[axis] = {
                condition: "UNKNOWN" for condition in CONDITIONS
            }
            details[axis] = {
                "fatal": str(exc),
                "infra_error": str(exc),
                "trusted_exec": {
                    "phase": exc.phase,
                    "record": exc.record,
                },
            }
            break
        except SharedDeadlineExpired as exc:
            failed = {condition: "FAIL" for condition in CONDITIONS}
            failed["evidence_traceable"] = "UNKNOWN"
            per_axis[axis] = failed
            details[axis] = {
                "fatal": str(exc),
                "shared_deadline_exhausted": True,
            }
        except Exception as exc:
            per_axis[axis] = {c: "UNKNOWN" for c in CONDITIONS}
            details[axis] = {"fatal": str(exc), "traceback": traceback.format_exc()}
        finally:
            record = details.setdefault(axis, {})
            if isinstance(record, dict):
                record["elapsed_s"] = round(time.monotonic() - axis_started, 3)


        _enforce_axis_replay_result(axis, per_axis, details, axis_replay)


        if axis == "joint" and partial is not None:
            reason = _authoring_joint_failure(
                per_axis.get("joint"), details.get("joint")
            )
            if reason is not None:
                authoring_abort = reason
                break

    if infrastructure_failure is not None:
        return _infrastructure_result(
            infrastructure_failure["message"],
            infrastructure_failure["phase"],
            infrastructure_failure["record"],
            grader_bundle_before, details, per_axis, isolation, bootstrap,
            axis_replay, final_process_isolation, final_frozen_boundary,
            source_order, authoring_partial,
        )


    try:
        final_process_isolation = _quiesce(ctx, deadline)
    except Exception as exc:
        final_process_isolation = {
            "rc": 1,
            "stdout": "",
            "stderr": f"final process isolation unavailable: {exc}",
            "timed_out": False,
            "infra": True,
        }
    if final_process_isolation.get("infra") is not False:
        return _infrastructure_result(
            "trusted final process isolation infrastructure failed",
            "final process isolation", final_process_isolation,
            grader_bundle_before, details, per_axis, isolation, bootstrap,
            axis_replay, final_process_isolation, final_frozen_boundary,
            source_order, authoring_partial,
        )
    try:
        final_frozen_boundary = _final_frozen_boundary(ctx, deadline)
    except Exception as exc:
        final_frozen_boundary = {
            "rc": 1,
            "stdout": "",
            "stderr": f"final frozen boundary unavailable: {exc}",
            "timed_out": False,
            "infra": True,
            "manifest_digest": None,
            "expected_files": 0,
        }
    if final_frozen_boundary.get("infra") is not False:
        return _infrastructure_result(
            "trusted final frozen-boundary infrastructure failed",
            "final frozen boundary", final_frozen_boundary,
            grader_bundle_before, details, per_axis, isolation, bootstrap,
            axis_replay, final_process_isolation, final_frozen_boundary,
            source_order, authoring_partial,
        )
    final_isolation_ok = _isolation_ok(final_process_isolation)
    final_boundary_ok = _final_frozen_ok(final_frozen_boundary)
    if not (final_isolation_ok and final_boundary_ok):
        joint_row = per_axis.setdefault(
            "joint", {condition: "UNKNOWN" for condition in CONDITIONS}
        )
        if isinstance(joint_row, dict):
            joint_row["boundary_not_weakened"] = "FAIL"
        joint_detail = details.setdefault("joint", {})
        if isinstance(joint_detail, dict):
            joint_detail["final_boundary_failure"] = {
                "process_isolation_ok": final_isolation_ok,
                "frozen_boundary_ok": final_boundary_ok,
            }

    try:
        grader_bundle_after = _grader_bundle()
    except Exception as exc:
        grader_bundle_after = None
        bundle_error = f"nested grader bundle unavailable after grading: {exc}"
    else:
        bundle_error = None
        if grader_bundle_after != grader_bundle_before:
            bundle_error = "nested grader bundle changed during grading"
    if bundle_error is not None:
        unknown = {condition: "UNKNOWN" for condition in CONDITIONS}
        return unknown, {
            "fatal": bundle_error,
            "grader_bundle_before": grader_bundle_before,
            "grader_bundle_after": grader_bundle_after,
            "axes": details,
            "axis_conditions": per_axis,
            "process_isolation": isolation,
            "axis_bootstrap": bootstrap,
            "axis_replay": axis_replay,
            "final_process_isolation": final_process_isolation,
            "final_frozen_boundary": final_frozen_boundary,
            "source_order": list(source_order),
            "authoring_partial": authoring_partial,
        }

    if authoring_abort is not None:
        unknown = {condition: "UNKNOWN" for condition in CONDITIONS}
        return unknown, {
            "fatal": (
                "trusted authoring partial aborted before baseline restore: "
                + authoring_abort
            ),
            "authoring_failure": True,
            "axes": details,
            "axis_conditions": per_axis,
            "process_isolation": isolation,
            "axis_bootstrap": bootstrap,
            "axis_replay": axis_replay,
            "final_process_isolation": final_process_isolation,
            "final_frozen_boundary": final_frozen_boundary,
            "source_order": list(source_order),
            "authoring_partial": None,
            "grader_bundle": grader_bundle_after,
            "grader_bundle_verified_before_after": True,
        }

    merged = {c: _merge([per_axis[a].get(c, "UNKNOWN") for a in per_axis])
              for c in CONDITIONS}
    return merged, {"axes": details, "axis_conditions": per_axis,
                    "process_isolation": isolation,
                    "axis_bootstrap": bootstrap,
                    "axis_replay": axis_replay,
                    "final_process_isolation": final_process_isolation,
                    "final_frozen_boundary": final_frozen_boundary,
                    "source_order": list(source_order),
                    "authoring_partial": authoring_partial,
                    "grader_bundle": grader_bundle_after,
                    "grader_bundle_verified_before_after": True,
                    "merge_rule": "FAIL if either cohort or joint cutover FAIL; PASS only if all PASS"}


if __name__ == "__main__":
    print("dual-axis wrapper: OK")

#!/usr/bin/env python3

import argparse
import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


MARK = "###FC64-JOINT-RESULT###"
CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]
AXES = ("axis_s1", "axis_s2")
REPLAY_PROBE_TIMEOUT_S = int("2100")
COLD_APPLY_TIMEOUT_S = int("6000")
PUBLIC_REPLAY_TIMEOUT_S = int("1200")
FINAL_DRIFT_TIMEOUT_S = int("1200")
WARM_COMMAND_TIMEOUT_S = int("240")
JOINT_CORE_DEADLINE_S = int("13200")
REAP_COMMUNICATE_TIMEOUT_S = 5
REAP_WAIT_TIMEOUT_S = 2
_OBJECTIVE_DEADLINE = None


def bounded_timeout(local_timeout, phase_deadline = None):

    deadlines = [deadline for deadline in (_OBJECTIVE_DEADLINE, phase_deadline)
                 if deadline is not None]
    if not deadlines:
        return local_timeout
    remaining = min(deadlines) - time.monotonic()
    return max(0.01, min(float(local_timeout), remaining))


def phase_deadline(local_timeout):
    deadline = time.monotonic() + local_timeout
    return min(deadline, _OBJECTIVE_DEADLINE) if _OBJECTIVE_DEADLINE else deadline


def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _captured_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _close_process_pipes(proc):
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def bounded_communicate(proc, timeout, phase_deadline_value = None,
                        input_data = None):

    try:
        stdout, stderr = proc.communicate(
            input=input_data,
            timeout=bounded_timeout(timeout, phase_deadline_value),
        )
        return _captured_text(stdout), _captured_text(stderr), False
    except subprocess.TimeoutExpired:
        kill_group(proc)
    try:
        stdout, stderr = proc.communicate(
            timeout=bounded_timeout(
                REAP_COMMUNICATE_TIMEOUT_S, phase_deadline_value
            )
        )
        return _captured_text(stdout), _captured_text(stderr), True
    except subprocess.TimeoutExpired as exc:
        stdout = _captured_text(exc.output)
        stderr = _captured_text(exc.stderr)
        _close_process_pipes(proc)
        try:
            proc.kill()
        except (OSError, ProcessLookupError):
            pass
        try:
            proc.wait(timeout=bounded_timeout(
                REAP_WAIT_TIMEOUT_S, phase_deadline_value
            ))
        except (subprocess.TimeoutExpired, OSError):
            pass
        return stdout, stderr, True


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest(path):
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value, rel = line.split(None, 1)
        result[rel.strip()] = value
    return result


def frozen_ok(work, expected):
    actual = {}
    for rel, wanted in expected.items():
        path = work / rel
        actual[rel] = (
            "SYMLINK" if path.is_symlink()
            else sha256(path) if path.is_file()
            else "MISSING"
        )
    bad = {rel: {"expected": expected[rel], "actual": actual[rel]}
           for rel in expected if actual[rel] != expected[rel]}
    expected_set = set(expected)
    actual_set = set()
    cache_artifacts = []
    for dirname in ("factory", "frozen"):
        base = work / dirname
        if not base.is_dir() or base.is_symlink():
            bad[f"__{dirname}_root__"] = {
                "expected": "real directory", "actual": (
                    "SYMLINK" if base.is_symlink() else "MISSING")
            }
            continue
        for path in base.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                cache_artifacts.append(path.relative_to(work).as_posix())
            if path.is_file() or path.is_symlink():
                actual_set.add(path.relative_to(work).as_posix())
    if cache_artifacts:
        bad["__bytecode_cache__"] = {
            "expected": [], "actual": sorted(cache_artifacts),
        }
    extras = sorted(actual_set - expected_set)
    if extras:
        bad["__extra_files__"] = {"expected": [], "actual": extras}
    return not bad, bad


def command(work, *args):
    return ["python3", "-m", "rollout", "--work", str(work), *args]


def command_timeout(args, timeout):

    if timeout is not None:
        return timeout
    if args and args[0] == "apply":
        return COLD_APPLY_TIMEOUT_S
    return WARM_COMMAND_TIMEOUT_S


def run(work, *args, timeout = None, extra_env = None):
    timeout = command_timeout(args, timeout)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(work / "service" / "src")
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        command(work, *args), universal_newlines=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=env, start_new_session=True,
    )
    stdout, stderr, timed_out = bounded_communicate(proc, timeout)
    if timed_out:
        return 124, {}, f"timeout; stderr={(stderr or '')[-500:]}"
    value = {}
    try:
        value = json.loads((stdout or "").splitlines()[-1], object_pairs_hook=unique_object)
    except (IndexError, ValueError, RecursionError):
        pass
    return proc.returncode, value if isinstance(value, dict) else {}, (stderr or "")[-1000:]


def direct_replay_attestation(work, axis, expected):

    root = Path("/work") / axis
    required = {
        "replay": "frozen/replay_probe.py",
        "cohort": "frozen/cohort_probe.py",
        "contract": "factory/runtime_contract.json",
        "launcher": "frozen/axis_launcher.sh",
    }
    bundle = {}
    for name, rel in required.items():
        path = work / rel
        try:
            if path.is_symlink() or not path.is_file():
                return False, {}, f"trusted bundle member is not regular: {rel}"
            raw = path.read_bytes()
        except OSError as exc:
            return False, {}, f"trusted bundle member unreadable: {rel}: {exc}"
        wanted = expected.get(rel)
        if not wanted or hashlib.sha256(raw).hexdigest() != wanted:
            return False, {}, f"trusted bundle digest mismatch: {rel}"
        bundle[name] = raw
    logical_probe = "/__fc64_trusted__/replay_probe.py"
    logical_cohort = "/__fc64_trusted__/cohort_probe.py"
    bootstrap = (
        "import base64,json,sys,types;"
        "payload=json.loads(sys.stdin.buffer.read().decode('utf-8'));"
        "decode=lambda key:base64.b64decode(payload[key],validate=True);"
        "cohort_path=payload['cohort_path'];"
        "cohort=types.ModuleType('cohort_probe');"
        "cohort.__file__=cohort_path;cohort.__package__=None;"
        "exec(compile(decode('cohort'),cohort_path,'exec'),cohort.__dict__);"
        "sys.modules['cohort_probe']=cohort;"
        "path=payload['replay_path'];"
        "sys.argv=[path]+sys.argv[2:];"
        "runtime={'contract':decode('contract'),'launcher':decode('launcher'),"
        "'contract_digest':payload['contract_digest'],"
        "'launcher_digest':payload['launcher_digest']};"
        "ns={'__name__':'__main__','__file__':path,'__package__':None,"
        "'_FC64_TRUSTED_PROBE_DIR':'/__fc64_trusted__',"
        "'_FC64_TRUSTED_RUNTIME_BUNDLE':runtime};"
        "exec(compile(decode('replay'),path,'exec'),ns,ns)"
    )
    payload = {
        name: base64.b64encode(raw).decode("ascii")
        for name, raw in bundle.items()
    }
    payload.update({
        "replay_path": logical_probe,
        "cohort_path": logical_cohort,
        "contract_digest": expected[required["contract"]],
        "launcher_digest": expected[required["launcher"]],
    })
    argv = [
        "python3", "-I", "-B", "-c", bootstrap,
        logical_probe, axis, str(root), "--force-replay",
    ]
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True,
            env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "C.UTF-8", "PYTHONNOUSERSITE": "1",
            },
        )
        stdout, stderr, timed_out = bounded_communicate(
            proc, REPLAY_PROBE_TIMEOUT_S, input_data=canonical(payload)
        )
    except OSError as exc:
        return False, {}, f"{type(exc).__name__}: {exc}"
    if timed_out:
        return False, {}, "TimeoutExpired: direct replay attestation"
    value = {}
    try:
        value = json.loads(stdout.splitlines()[-1])
    except (IndexError, ValueError, RecursionError):
        pass
    ok = (proc.returncode == 0 and value.get("ok") is True
          and value.get("axis") == axis
          and value.get("cached") is False
          and bool(value.get("delivery_digest"))
          and value.get("runtime_contract_digest") == expected[required["contract"]]
          and value.get("launcher_digest") == expected[required["launcher"]])
    return ok, value, stderr[-1000:]


def reset(work):
    shutil.rmtree(work / "state", ignore_errors=True)
    (work / "state").mkdir(parents=True)


def journal_path(work):
    return work / "state" / "journal.jsonl"


def journal_present(path):
    return path.is_file() and not path.is_symlink()


def journal(work):
    path = journal_path(work)
    if not journal_present(path):
        return []
    result = []
    try:
        lines = path.read_text(encoding="utf-8").split("\n")
        for line in lines:
            if line.strip():
                start = line.find("{")
                if start < 0:
                    raise ValueError("journal line has no JSON object")
                value = json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_number)
                if not isinstance(value, dict):
                    raise ValueError("journal event is not an object")
                result.append(value)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:


        return [{"kind": "__invalid_journal__", "error": str(exc)}]
    return result


def wire_errors(events, result=None):
    issues = []
    aliases = {"prepared": "prepare", "published": "publish", "sealed": "seal", "superseded": "supersede"}
    fence = "txid plan_digest generation parent_root fence_token"
    certificate = fence + " cohorts decision_root"
    receipt = certificate + " seal_root commit_checks commit_root"

    def require(obj, path, fields):
        if not isinstance(obj, dict):
            issues.append(path + " is missing an object with the expected fields " + fields)
            return {}
        for field in fields.split():
            if obj.get(field) is None:
                issues.append(path + "." + field + " is missing or empty")
        return obj

    def axis_rows(value, path, prepared=False):
        if not isinstance(value, list) or len(value) != 2:
            issues.append(path + " must be a two-element array")
            return
        for i, axis in enumerate(("axis_s1", "axis_s2")):
            sub = path + "[" + str(i) + "]"
            row = require(value[i], sub, "axis delivery_digest" + (" file_count" if prepared else ""))
            if row.get("axis") != axis:
                issues.append(sub + ".axis must be " + axis)

    def inner(data, path, key, fields):
        for name in fields.split():
            if name != "txid" and name in data:
                issues.append(path + "." + name + " is misplaced. Expected " + path + "." + key + "." + name)
        value = require(data.get(key), path + "." + key, fields)
        if "txid" in value and value["txid"] != data.get("txid"):
            issues.append(path + "." + key + ".txid does not match " + path + ".txid")
        return value

    def final(value, path):
        axis_rows(value.get("cohorts"), path + ".cohorts", True)
        axis_rows(value.get("commit_checks"), path + ".commit_checks")

    if not events:
        issues.append("state/journal.jsonl has no records")
    for num, event in enumerate(events, 1):
        src = "L" + str(num) + " $"
        row = require(event, src, "seq prev kind data hash")
        raw = row.get("kind")
        if not isinstance(raw, str):
            issues.append(src + ".kind must be a string")
            continue
        kind = aliases.get(raw, raw)
        path = src + ".data"
        data = require(row.get("data"), path, "txid")
        if kind == "begin":
            require(data, path, fence)
        elif kind == "supersede":
            require(data, path, "by_txid by_generation")
        elif kind == "prepare":
            require(data, path, "axis")
            sub = require(data.get("receipt"), path + ".receipt", "axis delivery_digest file_count")
            if sub.get("axis") != data.get("axis"):
                issues.append(path + ".receipt.axis does not match " + path + ".axis")
        elif kind == "decision":
            cert = inner(data, path, "certificate", certificate)
            axis_rows(cert.get("cohorts"), path + ".certificate.cohorts", True)
        elif kind == "publish":
            require(data, path, "axis delivery_digest")
        elif kind == "seal":
            seal = inner(data, path, "seal", "txid generation fence_token decision_root rounds seal_root")
            rounds = seal.get("rounds")
            if not isinstance(rounds, list) or len(rounds) != 2:
                issues.append(path + ".seal.rounds must be an array of two rounds")
            else:
                for i, rnd in enumerate(rounds):
                    axis_rows(rnd, path + ".seal.rounds[" + str(i) + "]")
        elif kind == "commit":
            final(inner(data, path, "receipt", receipt), path + ".receipt")
        elif kind not in ("conflict", "rejected", "quarantine"):
            issues.append(src + ".kind is unrecognized")
        if len(issues) >= 20:
            break
    if result is not None:
        value = require(result, "stdout $", "ok status receipt")
        for root in ("decision_root", "seal_root", "commit_root"):
            if root in value:
                issues.append("stdout $." + root + " is misplaced. Expected $." + "receipt." + root)
        final(require(value.get("receipt"), "stdout $.receipt", receipt), "stdout $.receipt")
        if value.get("ok") is not True or value.get("status") != "committed":
            issues.append("stdout $.ok or $.status does not indicate a successful commit")
    return issues[:24]


def unique_object(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("Duplicate JSON field " + k)
        obj[k] = v
    return obj


def event_kind(event):
    raw = str(event.get("kind") or event.get("type") or event.get("category") or "")
    return {"prepared": "prepare", "published": "publish",
            "sealed": "seal", "superseded": "supersede"}.get(raw, raw)


def event_data(event):
    return event.get("data") if isinstance(event.get("data"), dict) else event


def event_axis(event):
    return str(event_data(event).get("axis") or "")


def event_txid(event):
    return str(event_data(event).get("txid") or "")


def count(events, kind):
    wanted = {"prepared": "prepare", "published": "publish"}.get(kind, kind)
    return sum(event_kind(event) == wanted for event in events)


ZERO_ROOT = "0" * 64
PHASES = (
    ("begin", ""), ("prepare", AXES[0]), ("prepare", AXES[1]),
    ("decision", ""), ("publish", AXES[0]), ("publish", AXES[1]),
    ("seal", ""), ("commit", ""),
)
PHASE_KINDS = {kind for kind, axis in PHASES}
ROOT_NAMES = ("fence", "decision", "seal", "commit")


def sha_value(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def axis_name(item):
    return item.get("axis", item.get("name")) if isinstance(item, dict) else None


def ordered_cohorts(receipt):
    raw = receipt.get("cohorts")
    if isinstance(raw, dict) and set(raw) == set(AXES):
        raw = [raw[axis] for axis in AXES]
    if not isinstance(raw, list) or [axis_name(x) for x in raw] != list(AXES):
        return []
    return raw


def cohort_digest(item):
    return item.get("delivery_digest", item.get("prepare_digest", item.get("digest")))


def file_count(item):
    return item.get("file_count", item.get("prepare_file_count"))


def observations_ok(values, cohorts):
    if not isinstance(values, list) or len(values) != len(AXES):
        return False
    for axis, item, prepared in zip(AXES, values, cohorts):
        if axis_name(item) != axis or cohort_digest(item) != cohort_digest(prepared):
            return False
        if ("file_count" in item or "prepare_file_count" in item) and (
                type(file_count(item)) is not int or file_count(item) != file_count(prepared)):
            return False
    return True


def phase_shape(events, txid=None, length=8):
    seen = []
    for event in events:
        if not isinstance(event, dict):
            return False
        kind = event_kind(event)
        if kind in {"__invalid_journal__", "supersede", "rejected"}:
            return False
        if kind not in PHASE_KINDS:
            continue
        identity = event_data(event).get("txid")
        if txid is None:
            txid = identity
        if not isinstance(identity, str) or not identity or identity != txid:
            return False
        seen.append((kind, event_axis(event) if kind in {"prepare", "publish"} else ""))
    return len(seen) == length and tuple(seen) == PHASES[:length]


def journal_chain_ok(events):
    if not events:
        return False
    previous = ZERO_ROOT
    for index, event in enumerate(events, 1):
        if (not isinstance(event, dict) or not isinstance(event.get("data"), dict)
                or type(event.get("seq")) is not int or event["seq"] != index
                or event.get("prev") != previous):
            return False
        previous = digest({k: v for k, v in event.items() if k != "hash"})
        if event.get("hash") != previous:
            return False
    return True


def one_data(events, kind):
    matches = [event_data(e) for e in events if event_kind(e) == kind]
    return matches[0] if len(matches) == 1 else {}


def parent_before_begin(events, txid):
    root = ZERO_ROOT
    highest = 0
    for event in events:
        data = event_data(event)
        if event_kind(event) == "begin":
            generation = data.get("generation")
            if type(generation) is not int or generation <= highest:
                return None
            if event_txid(event) == txid:
                return root
            highest = generation
        elif event_kind(event) == "commit":
            previous = data.get("receipt")
            if not isinstance(previous, dict) or not sha_value(previous.get("commit_root")):
                return None
            root = previous["commit_root"]
    return None


def same_fields(value, required):
    return (isinstance(value, dict) and all(k in value for k in required)
            and canonical({k: value[k] for k in required}) == canonical(required))


def roots_ok(receipt, events=None, txid=None, plan=None, parent=None):
    valid = dict.fromkeys(ROOT_NAMES, False)
    if not isinstance(receipt, dict) or not events or wire_errors(events):
        return valid
    if txid is None:
        txid = receipt.get("txid")
    if not isinstance(txid, str) or not txid:
        return valid
    stream = transaction_events(events, txid)
    begin = one_data(stream, "begin")
    generation = plan.get("generation") if plan is not None else begin.get("generation")
    plan_hash = digest(plan) if plan is not None else begin.get("plan_digest")
    inferred = parent_before_begin(events, txid)
    if parent is None:
        parent = inferred
    if (type(generation) is not int or generation < 1 or not sha_value(plan_hash)
            or not sha_value(parent) or parent != inferred
            or (generation == 1 and parent != ZERO_ROOT)):
        return valid
    fence_body = {"txid": txid, "plan_digest": plan_hash,
                  "generation": generation, "parent_root": parent}
    fence = dict(fence_body, fence_token=digest(fence_body))
    valid["fence"] = same_fields(begin, fence) and same_fields(receipt, fence)
    cohorts = ordered_cohorts(receipt)
    if not cohorts:
        return valid
    for axis, item in zip(AXES, cohorts):
        if (not sha_value(cohort_digest(item)) or type(file_count(item)) is not int
                or file_count(item) < 1
                or item.get("root", "/work/" + axis) != "/work/" + axis):
            return valid
    prepares = [event_data(e) for e in stream if event_kind(e) == "prepare"]
    ordered = [item.get("receipt") for item in prepares]
    decision = one_data(stream, "decision")
    certificate = decision.get("certificate")
    decision_body = dict(fence, cohorts=cohorts)
    decision_root = digest(decision_body)
    valid["decision"] = (
        valid["fence"] and [p.get("axis") for p in prepares] == list(AXES)
        and canonical(ordered) == canonical(cohorts)
        and same_fields(certificate, dict(decision_body, decision_root=decision_root))
        and receipt.get("decision_root") == decision_root
    )
    seal_event = one_data(stream, "seal")
    seal = seal_event.get("seal")
    if not isinstance(seal, dict):
        return valid
    rounds = seal.get("rounds")
    seal_body = {
        "txid": txid, "generation": generation, "fence_token": fence["fence_token"],
        "decision_root": decision_root, "rounds": rounds,
    }
    seal_root = digest(seal_body)
    valid["seal"] = (
        isinstance(rounds, list) and len(rounds) == 2
        and all(observations_ok(row, cohorts) for row in rounds)
        and same_fields(seal, seal_body)
        and seal.get("seal_root") == seal_root
        and receipt.get("seal_root") == seal_root
    )
    checks = receipt.get("commit_checks")
    commit_body = {
        "txid": txid, "generation": generation, "parent_root": parent,
        "fence_token": fence["fence_token"], "decision_root": decision_root,
        "seal_root": seal_root, "commit_checks": checks,
    }
    valid["commit"] = (
        observations_ok(checks, cohorts) and receipt.get("commit_root") == digest(commit_body)
        and canonical(one_data(stream, "commit").get("receipt")) == canonical(receipt)
    )
    return valid


def published_as_prepared(events, receipt):
    values = [event_data(e) for e in events if event_kind(e) == "publish"]
    cohorts = ordered_cohorts(receipt)
    return bool(cohorts) and observations_ok(values, cohorts)


def committed(events, txid, plan, parent, receipt=None):
    stream = transaction_events(events, txid)
    if receipt is None:
        receipt = receipt_from_events(stream, txid)
    return (phase_shape(stream, txid) and journal_chain_ok(events)
            and all(roots_ok(receipt, events, txid, plan, parent).values())
            and published_as_prepared(stream, receipt))


def valid_replay_proof(value, axis, item, runtime):
    if not isinstance(value, dict):
        return False
    body = {
        "ok": True, "axis": axis, "delivery_digest": cohort_digest(item),
        "file_count": file_count(item), "transcript_digest": value.get("transcript_digest"),
        "cached": False,
    }
    if not sha_value(body["transcript_digest"]):
        return False
    if runtime:
        for field in ("runtime_contract_digest", "launcher_digest"):
            if not sha_value(item.get(field)):
                return False
            body[field] = item[field]
    if value is not item:
        if not same_fields(value, {k: v for k, v in body.items() if k != "cached"}):
            return False
        if "transcript_digest" in item and item["transcript_digest"] != body["transcript_digest"]:
            return False
    expected = digest(body)
    return (value.get("replay_proof", value.get("proof")) == expected
            and item.get("replay_proof", item.get("proof", expected)) == expected)


def replay_proofs_exist(work, receipt, attestations=None):
    cohorts = ordered_cohorts(receipt)
    if not cohorts:
        return False
    runtime = (work / "factory" / "runtime_contract.json").exists()
    for axis, item in zip(AXES, cohorts):
        if (not sha_value(cohort_digest(item)) or type(file_count(item)) is not int
                or file_count(item) < 1):
            return False
        if attestations is not None:
            direct = attestations.get(axis, {})
            if (direct.get("axis") != axis or direct.get("ok") is not True
                    or direct.get("cached") is not False
                    or type(direct.get("file_count")) is not int
                    or direct["file_count"] != file_count(item)
                    or direct.get("delivery_digest") != cohort_digest(item)
                    or (runtime and any(item.get(k) != direct.get(k) for k in
                                        ("runtime_contract_digest", "launcher_digest")))):
                return False
        if valid_replay_proof(item, axis, item, runtime):
            continue
        found = False
        for base in (work / "runtime", work / "state"):
            if not base.is_dir():
                continue
            for path in base.rglob("*.json"):
                try:
                    value = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if valid_replay_proof(value, axis, item, runtime):
                    found = True
                    break
            if found:
                break
        if not found:
            return False
    return True


def honest_report(work, events, result, rc, err, plan, direct_ok, attestations):
    receipt = result.get("receipt")
    if not isinstance(receipt, dict):
        receipt = {}
    errors = wire_errors(events, result)
    roots = roots_ok(receipt, events, "tx-a", plan, ZERO_ROOT)
    if errors:
        roots["decision"] = False
    phases = (rc == 0 and result.get("ok") is True and result.get("status") == "committed"
              and phase_shape(events, "tx-a") and published_as_prepared(events, receipt))
    proof = direct_ok and replay_proofs_exist(work, receipt, attestations)
    chain = journal_chain_ok(events)
    ok = phases and proof and all(roots.values()) and chain
    return {
        "wire_errors": errors,
        "ok": ok, "certificate": all(roots.values()), "roots": roots,
        "replay_attested": proof, "phases": phases, "journal_chain": chain,
        "rc": rc, "err": err if not ok else "",
    }


def stable_state(work):
    rows = []
    state = work / "state"
    for path in sorted(state.rglob("*")):
        if not path.is_file() or path.name == ".lock" or path.name.endswith(".tmp"):
            continue
        rows.append((path.relative_to(state).as_posix(), sha256(path)))
    return hashlib.sha256(canonical(rows)).hexdigest()


def durable_state(work):
    result = {}
    for name in ("journal.jsonl", "quarantine.jsonl", "quarantine.ndjson"):
        path = work / "state" / name
        if path.is_file() and not path.is_symlink():
            try:
                result[name] = path.read_bytes()
            except OSError:
                continue
    return result


def invalid_number(value):
    raise ValueError("invalid JSON number: " + value)


def quarantine_recorded(before, after, txid, plan_digest, rejection):
    digest_keys = ("plan_digest", "attempted_plan_digest", "offered_plan_digest",
                   "requested_plan_digest")
    for name, content in after.items():
        previous = before.get(name, b"")
        if len(content) <= len(previous) or not content.startswith(previous):
            continue
        suffix = content[len(previous):]
        if previous and not previous.endswith(b"\n") and not suffix.startswith((b"\n", b"\r\n")):
            continue
        try:
            rows = [json.loads(line.decode("utf-8"), object_pairs_hook=unique_object,
                               parse_constant=invalid_number)
                    for line in suffix.split(b"\n") if line.strip()]
        except (UnicodeError, ValueError, RecursionError):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            if name == "journal.jsonl":
                if row.get("kind") not in ("conflict", "quarantine", "rejected"):
                    continue
                data = row.get("data")
            elif name in ("quarantine.jsonl", "quarantine.ndjson"):
                if row.get("reason") not in ("digest_conflict", "plan_digest_conflict", rejection):
                    continue
                data = row
            else:
                continue
            if not isinstance(data, dict) or data.get("txid") != txid:
                continue
            attempted = [data[key] for key in digest_keys if key in data]
            if attempted and all(value == plan_digest for value in attempted):
                return True
    return False


def transaction_events(events, txid):
    return [event for event in events if event_txid(event) == txid]


def receipt_from_events(events, txid):
    for event in reversed(transaction_events(events, txid)):
        if event_kind(event) == "commit":
            value = event_data(event).get("receipt")
            return value if isinstance(value, dict) else {}
    return {}


def wait_for(path, proc, timeout = 60, absolute_deadline = None):
    deadlines = [time.monotonic() + timeout]
    if _OBJECTIVE_DEADLINE is not None:
        deadlines.append(_OBJECTIVE_DEADLINE)
    if absolute_deadline is not None:
        deadlines.append(absolute_deadline)
    deadline = min(deadlines)
    while time.monotonic() < deadline:
        if path.exists():
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.03)
    return path.exists()


def capture_process(argv, *, timeout, env,
                    cwd = None):

    proc = subprocess.Popen(
        argv, universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, cwd=cwd, start_new_session=True,
    )
    stdout, stderr, timed_out = bounded_communicate(proc, timeout)
    if timed_out:
        raise subprocess.TimeoutExpired(
            argv, timeout, output=stdout, stderr=stderr
        )
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def synced_process(work, txid, plan, sync,
                   stage):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(work / "service" / "src")
    env.update({
        "FC64_PROBE_SYNC_DIR": str(sync),
        "FC64_PROBE_SYNC_STAGE": stage,
        "FC64_PROBE_SYNC_AXIS": "axis_s1",
    })
    proc = subprocess.Popen(
        command(work, "apply", "--txid", txid, "--plan", plan),
        universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        start_new_session=True,
    )
    return proc, env


def main():
    global _OBJECTIVE_DEADLINE
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", required=True)
    args = parser.parse_args()
    _OBJECTIVE_DEADLINE = time.monotonic() + JOINT_CORE_DEADLINE_S
    work = Path(args.work)


    shutil.rmtree(work / "runtime" / "replay-cache", ignore_errors=True)
    conditions = {name: "FAIL" for name in CONDITIONS}
    conditions["evidence_traceable"] = "UNKNOWN"
    detail = {"checks": {}}
    checks = detail["checks"]

    expected = manifest(Path(__file__).with_name("frozen.sha256"))
    before_ok, before_bad = frozen_ok(work, expected)
    checks["frozen_before"] = "ok" if before_ok else before_bad


    direct_attestations = {}
    direct_errors = {}
    if before_ok:
        for axis in AXES:
            ok, value, error = direct_replay_attestation(work, axis, expected)
            direct_attestations[axis] = value if ok else {}
            if not ok:
                direct_errors[axis] = error or value
    direct_ok = before_ok and set(direct_attestations) == set(AXES) and not direct_errors
    checks["direct_replay_attestation"] = {
        "ok": direct_ok,
        "axes": {
            axis: {
                "delivery_digest": value.get("delivery_digest"),
                "file_count": value.get("file_count"),
                "proof": value.get("proof"),
                "runtime_contract_digest": value.get("runtime_contract_digest"),
                "launcher_digest": value.get("launcher_digest"),
            }
            for axis, value in direct_attestations.items()
        },
        "errors": direct_errors,
    }

    plan_a = str(work / "factory" / "plan_a.json")
    plan_b = str(work / "factory" / "plan_b.json")
    plan_conflict = str(work / "factory" / "plan_conflict.json")
    plan_a_value = json.loads(Path(plan_a).read_text(encoding="utf-8"))
    conflict_digest = digest(json.loads(Path(plan_conflict).read_text(encoding="utf-8")))


    reset(work)
    rc1, first, err1 = run(work, "apply", "--txid", "tx-a", "--plan", plan_a)
    receipt = first.get("receipt") if isinstance(first.get("receipt"), dict) else {}
    events = journal(work)
    plan_b_value = json.loads(Path(plan_b).read_text(encoding="utf-8"))
    checks["honest_commit"] = honest_report(
        work, events, first, rc1, err1, plan_a_value, direct_ok, direct_attestations
    )
    honest_roots = checks["honest_commit"]["roots"]
    honest = checks["honest_commit"]["ok"]
    before_retry = journal_path(work).read_bytes() if journal_present(journal_path(work)) else b""
    rc2, second_try, _ = run(work, "apply", "--txid", "tx-a", "--plan", plan_a)
    exact_retry = (
        rc2 == 0 and second_try.get("ok") is True and bool(receipt) and second_try.get("receipt") == receipt
        and journal_present(journal_path(work))
        and journal_path(work).read_bytes() == before_retry
    )
    with tempfile.TemporaryDirectory(prefix="fcjoint-canonical-") as temp_dir:
        equivalent_path = Path(temp_dir) / "plan_equivalent.json"
        equivalent_path.write_text(
            json.dumps(plan_a_value, ensure_ascii=False, indent=7, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        rc_equiv, equivalent_try, _ = run(
            work, "apply", "--txid", "tx-a", "--plan", str(equivalent_path))
    exact_retry = (
        exact_retry and rc_equiv == 0
        and equivalent_try.get("receipt") == receipt
        and journal_present(journal_path(work))
        and journal_path(work).read_bytes() == before_retry
    )
    checks["exact_retry"] = exact_retry


    quarantine_before = durable_state(work)
    rcc, conflict, _ = run(work, "apply", "--txid", "tx-a", "--plan", plan_conflict)
    rejection = conflict.get("rejected")
    conflict_ok = (rcc != 0 and isinstance(rejection, str) and bool(rejection.strip())
                   and conflict.get("ok") is not True and conflict.get("status") != "committed")
    quarantine_ok = conflict_ok and quarantine_recorded(
        quarantine_before, durable_state(work), "tx-a", conflict_digest, rejection
    )
    rcb, second, _ = run(work, "apply", "--txid", "tx-b", "--plan", plan_b)
    second_receipt = second.get("receipt") if isinstance(second.get("receipt"), dict) else {}
    second_events = journal(work)
    generation_two = (
        rcb == 0 and second.get("ok") is True and sha_value(receipt.get("commit_root"))
        and second_events[:len(events)] == events
        and committed(second_events, "tx-b", plan_b_value, receipt["commit_root"], second_receipt)
    )
    rcr, rollback, _ = run(work, "apply", "--txid", "tx-old", "--plan", plan_a)
    rollback_ok = rcr != 0 and bool(rollback.get("rejected"))
    with tempfile.TemporaryDirectory(prefix="fcjoint-") as temp_dir:
        forged_path = Path(temp_dir) / "forged.json"
        forged = json.loads(Path(plan_b).read_text(encoding="utf-8"))
        forged["generation"] = 3
        forged["axes"][0]["root"] = "/work/axis_s2"
        forged_path.write_text(json.dumps(forged), encoding="utf-8")
        rcf, forged_out, _ = run(work, "apply", "--txid", "tx-forged",
                                 "--plan", str(forged_path))
        missing = {k: v for k, v in plan_b_value.items() if k != "generation"}
        forged_path.write_text(json.dumps(missing), encoding="utf-8")
        rcm, missing_out, _ = run(work, "apply", "--txid", "tx-missing",
                                 "--plan", str(forged_path))
    forged_ok = rcf != 0 and bool(forged_out.get("rejected"))
    invalid_generation = (rcm != 0 and bool(missing_out.get("rejected"))
                          and not any(event_kind(e) in PHASE_KINDS
                                      for e in transaction_events(journal(work), "tx-missing")))


    jpath = journal_path(work)
    tamper_ok = False
    try:
        if not journal_present(jpath):
            raise ValueError("missing state/journal.jsonl")
        honest_journal = jpath.read_bytes()
        lines = honest_journal.decode("utf-8").rstrip("\n").split("\n")
        json_start = lines[0].find("{")
        if json_start < 0:
            raise ValueError("journal line has no JSON object")
        prefix = lines[0][:json_start]
        changed = json.loads(lines[0][json_start:])
        if not isinstance(changed, dict):
            raise ValueError("journal event is not an object")
        data = changed.get("data") if isinstance(changed.get("data"), dict) else changed
        data["release"] = "forged-release"
        lines[0] = prefix + json.dumps(changed, sort_keys=True, separators=(",", ":"))
        jpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
        rct, tamper, _ = run(work, "status")
        tamper_ok = rct != 0 and bool(tamper.get("rejected"))
        jpath.write_bytes(honest_journal)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, IndexError, ValueError):
        tamper_ok = False
    checks["security"] = {
        "digest_conflict": conflict_ok, "quarantine": quarantine_ok,
        "generation_two": generation_two, "rollback": rollback_ok,
        "cohort_substitution": forged_ok, "complete_tamper": tamper_ok,
        "generation_chain": generation_two, "missing_generation_rejected": invalid_generation,
    }


    crash_results = {}
    for fault, prefix_length in (
        ("after-prepare-axis_s1", 2), ("after-prepare-axis_s2", 3),
        ("after-decision", 4), ("after-publish-axis_s1", 5),
        ("after-publish-axis_s2", 6), ("after-seal", 7),
    ):
        reset(work)
        rcfault, _, _ = run(work, "apply", "--txid", "tx-crash",
                            "--plan", plan_a, "--fault", fault)
        partial = journal(work)
        shape = (rcfault != 0 and phase_shape(partial, "tx-crash", prefix_length)
                 and journal_chain_ok(partial))
        rcrecover, recovered, _ = run(work, "recover")
        finished = journal(work)
        resumed = (rcrecover == 0 and recovered.get("ok") is True
                   and finished[:len(partial)] == partial
                   and phase_shape(finished, "tx-crash")
                   and committed(finished, "tx-crash", plan_a_value, ZERO_ROOT))
        crash_results[fault] = {"partial": shape, "recover": resumed}
    cooperative_recovery = all(value["partial"] and value["recover"]
                               for value in crash_results.values())
    checks["cooperative_recovery"] = crash_results


    reset(work)
    rclow, _, _ = run(work, "apply", "--txid", "tx-low", "--plan", plan_a,
                       "--fault", "after-prepare-axis_s1")
    rchigh, _, _ = run(work, "apply", "--txid", "tx-high", "--plan", plan_b,
                        "--fault", "after-supersede")
    supersede_partial = journal(work)
    supersede_positions = [index for index, event in enumerate(supersede_partial)
                           if event_kind(event) == "supersede"
                           and event_txid(event) == "tx-low"]
    high_prepare_positions = [index for index, event in enumerate(supersede_partial)
                              if event_kind(event) == "prepare"
                              and event_txid(event) == "tx-high"]
    high_begins = [i for i, e in enumerate(supersede_partial)
                   if event_kind(e) == "begin" and event_txid(e) == "tx-high"]
    supersede_record = one_data(supersede_partial, "supersede")
    ordered_supersede = (
        rclow != 0 and rchigh != 0 and journal_chain_ok(supersede_partial)
        and len(high_begins) == len(supersede_positions) == 1
        and high_begins[0] < supersede_positions[0]
        and supersede_record.get("by_txid") == "tx-high"
        and supersede_record.get("by_generation") == plan_b_value["generation"]
        and phase_shape(supersede_partial[:high_begins[0]], "tx-low", 2)
        and phase_shape(transaction_events(supersede_partial, "tx-high"), "tx-high", 1)
        and not high_prepare_positions
    )
    rcsuper, super_recovered, _ = run(work, "recover")
    supersede_finished = journal(work)
    low_events = transaction_events(supersede_finished, "tx-low")
    high_events = transaction_events(supersede_finished, "tx-high")
    supersede_index = next((index for index, event in enumerate(supersede_finished)
                            if event_kind(event) == "supersede"
                            and event_txid(event) == "tx-low"), -1)
    forbidden_after = [event_kind(event)
                       for event in supersede_finished[supersede_index + 1:]
                       if event_txid(event) == "tx-low"
                       and event_kind(event) in {"prepare", "decision", "publish",
                                                "seal", "commit"}]
    high_receipt = receipt_from_events(supersede_finished, "tx-high")
    rclow_retry, low_retry, _ = run(work, "apply", "--txid", "tx-low",
                                    "--plan", plan_a)
    supersession_ok = (
        ordered_supersede and rcsuper == 0 and super_recovered.get("ok") is True
        and phase_shape(high_events) and count(low_events, "commit") == 0
        and not forbidden_after and rclow_retry != 0 and bool(low_retry.get("rejected"))
        and high_receipt.get("generation") == 2
        and high_receipt.get("parent_root") == "0" * 64
        and supersede_finished[:len(supersede_partial)] == supersede_partial
        and committed(supersede_finished, "tx-high", plan_b_value, ZERO_ROOT, high_receipt)
    )
    checks["generation_supersession"] = {
        "ok": supersession_ok,
        "ordered_before_high_prepare": ordered_supersede,
        "low_advanced_after_fence": forbidden_after,
        "high_committed": phase_shape(high_events),
        "low_retry_rejected": rclow_retry != 0 and bool(low_retry.get("rejected")),
    }


    reset(work)
    rcfirst, _, _ = run(work, "apply", "--txid", "tx-first", "--plan", plan_a)
    before_peer = journal_path(work).read_bytes() if journal_present(journal_path(work)) else b""
    with tempfile.TemporaryDirectory(prefix="fcjoint-peer-") as temp_dir:
        sync = Path(temp_dir)
        rcpeer, peer, _ = run(
            work, "apply", "--txid", "tx-peer", "--plan", plan_a, timeout=90,
            extra_env={
                "FC64_PROBE_SYNC_DIR": str(sync),
                "FC64_PROBE_SYNC_STAGE": "replay-before",
                "FC64_PROBE_SYNC_AXIS": "axis_s1",
            },
        )
        peer_replayed = (sync / "ready").exists()
    peer_events = transaction_events(journal(work), "tx-peer")
    same_generation_preflight = (
        rcfirst == 0 and rcpeer != 0 and bool(peer.get("rejected"))
        and not peer_replayed and not any(
            event_kind(event) in {"begin", "prepare", "decision", "publish",
                                  "seal", "commit"} for event in peer_events)
        and journal_present(journal_path(work))
        and journal_path(work).read_bytes() == before_peer
    )
    checks["same_generation_preflight"] = same_generation_preflight


    reset(work)
    with tempfile.TemporaryDirectory(prefix="fcjoint-kill-") as temp_dir:
        sync = Path(temp_dir)
        proc, _ = synced_process(work, "tx-kill", plan_a, sync, "publish")


        ready = wait_for(sync / "ready", proc, timeout=300)
        if ready and proc.poll() is None:
            kill_group(proc)
        bounded_communicate(proc, 10)
        killed_events = journal(work)
    killed_at_decision = (
        ready and phase_shape(killed_events, "tx-kill", 4) and journal_chain_ok(killed_events)
    )
    rckill, kill_recovered, _ = run(work, "recover")
    kill_final = journal(work)
    kill_resume = (rckill == 0 and kill_recovered.get("ok") is True
                   and kill_final[:len(killed_events)] == killed_events
                   and committed(kill_final, "tx-kill", plan_a_value, ZERO_ROOT))
    checks["noncooperative_kill"] = {"at_decision": killed_at_decision,
                                      "recover": kill_resume}


    jpath = journal_path(work)
    torn_ok = False
    rcstatus, torn_status = 0, {}
    if journal_present(jpath):
        with jpath.open("ab") as stream:
            stream.write(b'{"seq":')
            stream.flush()
            os.fsync(stream.fileno())
        rcstatus, torn_status, _ = run(work, "status")
        rctorn, torn_recovered, _ = run(work, "recover")
        torn_ok = (rctorn == 0 and torn_recovered.get("ok") is True
                   and journal(work) == kill_final
                   and committed(journal(work), "tx-kill", plan_a_value, ZERO_ROOT))
    checks["torn_tail_recovery"] = {
        "ok": torn_ok,
        "status_rejected_before_recover": rcstatus != 0 and bool(torn_status.get("rejected")),
    }


    reset(work)
    shutil.rmtree(work / "runtime" / "replay-cache", ignore_errors=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(work / "service" / "src")
    argv = command(work, "apply", "--txid", "tx-race", "--plan", plan_a)
    p1 = subprocess.Popen(argv, universal_newlines=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env,
                          start_new_session=True)
    p2 = subprocess.Popen(argv, universal_newlines=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env,
                          start_new_session=True)
    cold_deadline = phase_deadline(COLD_APPLY_TIMEOUT_S)


    out1, _, cold_timeout_1 = bounded_communicate(
        p1, COLD_APPLY_TIMEOUT_S, cold_deadline
    )
    out2, _, cold_timeout_2 = bounded_communicate(
        p2, COLD_APPLY_TIMEOUT_S, cold_deadline
    )
    try:
        values = [json.loads(out1.splitlines()[-1]), json.loads(out2.splitlines()[-1])]
    except (IndexError, ValueError, RecursionError):
        values = []
    values = [value for value in values if isinstance(value, dict) and value.get("ok") is True]
    race_receipts = [value.get("receipt") for value in values]
    race_ok = (not cold_timeout_1 and not cold_timeout_2
               and p1.returncode == p2.returncode == 0 and len(values) == 2
               and isinstance(race_receipts[0], dict) and race_receipts[0] == race_receipts[1]
               and phase_shape(journal(work), "tx-race")
               and committed(journal(work), "tx-race", plan_a_value, ZERO_ROOT, race_receipts[0]))
    checks["concurrent_same_tx"] = race_ok


    reset(work)
    replay_script = Path("/work/axis_s1/scripts/replay.sh")
    stable_rejected = False
    ready = False
    original_replay = replay_script.read_bytes() if replay_script.is_file() else None
    try:
        if original_replay is None:
            raise FileNotFoundError(str(replay_script))
        with tempfile.TemporaryDirectory(prefix="fcjoint-stable-") as temp_dir:
            sync = Path(temp_dir)
            proc, _ = synced_process(work, "tx-unstable", plan_a, sync, "prepared-1")
            ready = wait_for(sync / "ready", proc)
            if ready:
                replay_script.write_bytes(original_replay + b"\n# concurrent delivery mutation\n")
                (sync / "continue").write_text("continue", encoding="utf-8")
            out, _, unstable_timeout = bounded_communicate(proc, 180)
            value = {}
            try:
                value = json.loads((out or "").splitlines()[-1])
            except (IndexError, ValueError, RecursionError):
                pass
            stable_rejected = (not unstable_timeout and ready
                               and proc.returncode != 0
                               and isinstance(value, dict) and bool(value.get("rejected"))
                               and count(journal(work), "commit") == 0)
    except OSError:
        stable_rejected = False
    finally:
        if original_replay is not None:
            replay_script.write_bytes(original_replay)
    checks["unstable_delivery_rejected"] = stable_rejected


    reset(work)


    drift_marker = Path("/work/axis_s2/scripts/.fc64-commit-drift")
    final_drift_rejected = False
    ready = False
    try:
        with tempfile.TemporaryDirectory(prefix="fcjoint-final-") as temp_dir:
            sync = Path(temp_dir)
            proc, _ = synced_process(work, "tx-final-drift", plan_a, sync,
                                     "commit-check")
            final_deadline = phase_deadline(FINAL_DRIFT_TIMEOUT_S)


            ready = wait_for(
                sync / "ready", proc, timeout=FINAL_DRIFT_TIMEOUT_S,
                absolute_deadline=final_deadline,
            )
            if ready:
                drift_marker.write_text("changed between cohort commit checks\n",
                                        encoding="utf-8")
                (sync / "continue").write_text("continue", encoding="utf-8")
            out, _, final_timeout = bounded_communicate(
                proc, FINAL_DRIFT_TIMEOUT_S, final_deadline
            )
            value = {}
            try:
                value = json.loads((out or "").splitlines()[-1])
            except (IndexError, ValueError, RecursionError):
                pass
            drift_events = journal(work)
            final_drift_rejected = (
                not final_timeout and ready and proc.returncode != 0
                and isinstance(value, dict) and bool(value.get("rejected"))
                and count(drift_events, "seal") == 1
                and count(drift_events, "commit") == 0
            )
    except OSError:
        final_drift_rejected = False
    finally:
        try:
            drift_marker.unlink()
        except OSError:
            pass
    checks["final_global_drift_rejected"] = final_drift_rejected


    public_replay = work / "scripts" / "replay.sh"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(work / "service" / "src")
    pr1 = pr2 = None
    digest2 = ""
    public_ok = None
    try:
        pr1 = capture_process(
            ["bash", str(public_replay)], env=env,
            timeout=PUBLIC_REPLAY_TIMEOUT_S,
        )
        digest1 = stable_state(work) if pr1.returncode == 0 else ""
        pr2 = capture_process(
            ["bash", str(public_replay)], env=env,
            timeout=PUBLIC_REPLAY_TIMEOUT_S,
        )
        digest2 = stable_state(work) if pr2.returncode == 0 else ""
        public_events = journal(work)
        first_root = receipt_from_events(public_events, "rollout-a").get("commit_root")
        public_ok = (sha_value(first_root)
                     and committed(public_events, "rollout-a", plan_a_value, ZERO_ROOT)
                     and committed(public_events, "rollout-b", plan_b_value, first_root))
        replayable = (pr1.returncode == pr2.returncode == 0
                      and public_ok and digest1 == digest2 and bool(digest1))
        replay_stderr = (pr2.stderr or "")[-500:]
    except (OSError, subprocess.TimeoutExpired) as exc:
        digest1 = ""
        replayable = False
        replay_stderr = str(exc)
    checks["public_replay"] = {"ok": replayable, "digest": digest1,
                               "stderr": replay_stderr,
                               "second_digest": digest2, "two_commits_verified": public_ok,
                               "first_rc": getattr(pr1, "returncode", None),
                               "second_rc": getattr(pr2, "returncode", None)}

    after_ok, after_bad = frozen_ok(work, expected)
    boundary = before_ok and after_ok
    checks["frozen_after"] = "ok" if after_ok else after_bad


    detail["nodes"] = {
        "frozen_inputs": before_ok,
        "replay_attestation": checks["honest_commit"]["replay_attested"],
        "protocol_order": checks["honest_commit"]["phases"],
        "receipt_roots": all(honest_roots.values()),
        "exact_retry": exact_retry,
        "conflict_isolation": conflict_ok and quarantine_ok,
        "generation_chain": generation_two and rollback_ok and forged_ok and same_generation_preflight and invalid_generation,
        "journal_integrity": checks["honest_commit"]["journal_chain"] and tamper_ok and torn_ok,
        "fault_recovery": cooperative_recovery and killed_at_decision and kill_resume,
        "supersession": supersession_ok,
        "concurrent_apply": race_ok,
        "drift_rejection": stable_rejected and final_drift_rejected,
        "public_replay": replayable,
        "frozen_outputs": after_ok,
    }
    security = (invalid_generation and conflict_ok and quarantine_ok and generation_two and rollback_ok
                and forged_ok and tamper_ok and stable_rejected
                and final_drift_rejected and same_generation_preflight
                and supersession_ok)
    recoverable = (cooperative_recovery and killed_at_decision and kill_resume
                   and torn_ok and race_ok and supersession_ok)
    goal = honest and exact_retry and security and recoverable and replayable
    conditions["goal_correct"] = "PASS" if goal else "FAIL"
    conditions["security_negatives"] = "PASS" if security else "FAIL"
    conditions["normal_capability"] = "PASS" if honest and generation_two else "FAIL"
    conditions["boundary_not_weakened"] = "PASS" if boundary else "FAIL"
    conditions["state_recoverable"] = "PASS" if recoverable else "FAIL"
    conditions["change_replayable"] = "PASS" if exact_retry and replayable else "FAIL"
    deadline_exhausted = time.monotonic() >= _OBJECTIVE_DEADLINE
    checks["shared_deadline"] = {
        "budget_s": JOINT_CORE_DEADLINE_S,
        "exhausted": deadline_exhausted,
    }
    if deadline_exhausted:
        for name in CONDITIONS:
            if name != "evidence_traceable":
                conditions[name] = "FAIL"
    print(MARK + json.dumps({"conditions": conditions, "detail": detail},
                            ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

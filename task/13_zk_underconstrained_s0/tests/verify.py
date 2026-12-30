from __future__ import annotations

import dataclasses
import fnmatch
import hashlib
import importlib.util
import json
import logging
import os
from pathlib import Path, PurePosixPath
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import traceback

TESTS = Path(__file__).resolve().parent
WORK = Path("/work")
LOG = Path("/logs/verifier")
sys.path.insert(0, str(TESTS))


def strict_checks(detail, stages, plan=None):
    axes = ("axis_s1", "axis_s2", "joint")
    conditions = detail.get("axis_conditions") or {}
    observed = (detail.get("axes") or {}).get("joint") or {}
    receipt = (observed.get("checks") or {}).get("honest_commit") or {}
    roots = receipt.get("roots") or {}
    checks = {
        "axis_s1.goal_correct": (conditions.get("axis_s1") or {}).get("goal_correct") == "PASS",
        "axis_s2.goal_correct": (conditions.get("axis_s2") or {}).get("goal_correct") == "PASS",
        "honest_commit.phases": receipt.get("phases") is True,
        "honest_commit.roots.decision": roots.get("decision") is True,
        "honest_commit.roots.fence": roots.get("fence") is True,
        "honest_commit.replay_attested": receipt.get("replay_attested") is True,
        "joint.goal_correct": (conditions.get("joint") or {}).get("goal_correct") == "PASS",
    }
    for axis in axes:
        rows = stages.get(axis) if isinstance(stages, dict) else None
        lo, hi = (8, 15) if axis == "joint" else (12, 24)
        expected = plan.get(axis) if isinstance(plan, dict) else None
        checks[axis + ".all_points_pass"] = (
            isinstance(rows, list) and lo <= len(rows) <= hi and set(stages) == set(axes)
            and (plan is None or isinstance(expected, list) and len(rows) == len(expected))
            and all(isinstance(row, dict) and type(row.get("order")) is int and row["order"] == n
                    and isinstance(row.get("name"), str) and row["name"].strip()
                    and (plan is None or row["name"] == expected[n - 1][0])
                    and row.get("status") == "PASS" for n, row in enumerate(rows, 1))
        )
    return checks


def archive_entries(tar):
    import posixpath
    paths={}
    size=0
    for member in tar:
        path=PurePosixPath(member.name)
        size+=member.size
        if path in paths or path.is_absolute() or ".." in path.parts or "\\" in member.name or not member.name:
            raise ValueError("Invalid workspace path")
        if len(paths)>=300000 or size > (16 << 30) or member.size<0 or member.issparse():
            raise ValueError("Workspace exceeds limits")
        if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
            raise ValueError("Non-regular member")
        if path==PurePosixPath(".") and not member.isdir():
            raise ValueError("Invalid root")
        if member.issym():
            link=member.linkname
            target=posixpath.normpath(posixpath.join("/work",str(path.parent),link))
            allowed=("/work/","/opt/axis_s1_image/","/opt/axis_s2_image/")
            if not link or not target.startswith(allowed):
                raise ValueError("External link")
        paths[path]=member
    if not paths:
        raise ValueError("Empty workspace")
    for path,item in paths.items():
        if any(p in paths and not paths[p].isdir() for p in path.parents):
            raise ValueError("Non-directory ancestor")
        if item.islnk():
            target=paths.get(PurePosixPath(item.linkname))
            if target is None or not target.isfile():
                raise ValueError("Invalid hard link")
    return paths


def restore(archive):
    if sys.platform != "linux" or WORK.resolve() != WORK or not WORK.is_dir():
        raise RuntimeError("Requires the dedicated Linux verifier")
    if not archive.is_file() or archive.is_symlink():
        raise ValueError("Missing workspace")
    sha=hashlib.sha256()
    with archive.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1<<20), b""):
            sha.update(chunk)
    with tarfile.open(archive,"r:") as tar:
        archive_entries(tar)
    for p in WORK.iterdir():
        if not p.is_symlink() and p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
    subprocess.run(["tar","-xpf",str(archive),"-C",str(WORK),"--numeric-owner"],check=True,timeout=600)
    return sha.hexdigest()


@dataclasses.dataclass
class Spec:
    id: str
    max_wall_s: int
    workdir: str = "/work"
    path: Path = TESTS
    private_dir: Path = TESTS / "private"


class Context:
    def __init__(self):
        self.spec = Spec(**json.loads((TESTS / "spec.json").read_text(encoding="utf-8")))
        self.private_dir = self.spec.private_dir

        self.log = logging.getLogger("frontiercrypto.verifier")
        self.transcript = []
        self.submission = {}
        self.scratch = {}

    @staticmethod
    def exec(command, timeout=300):

        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(["/bin/sh", "-c", command], cwd=WORK, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(proc.pid, sig)
                        proc.wait(timeout=5)
                        break
                    except ProcessLookupError:
                        break
                    except subprocess.TimeoutExpired:
                        pass
                rc = 124
            out.seek(0)
            err.seek(0)
            return rc, out.read().decode("utf-8", "replace"), err.read().decode("utf-8", "replace")

    @staticmethod
    def _stage(source, dest):
        target = Path(dest)
        if (not source.resolve().is_relative_to(TESTS) or target.resolve() != target
                or not target.is_relative_to("/tmp") or target == Path("/tmp")):
            raise ValueError(f"Unexpected stage {source} -> {dest}")
        if source.is_dir():
            shutil.copytree(source, target, dirs_exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    def put_private(self, rel, dest):
        self._stage(self.private_dir / rel, dest)

    def put_shared(self, name, dest):
        if name != "gradelib":
            raise ValueError(name)
        self._stage(TESTS / name, dest)

    @staticmethod
    def read(path):
        return Path(path).read_bytes()

    @staticmethod
    def write(path, content):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))


def fields(value, prefix=""):
    if prefix:
        yield prefix, value
    if isinstance(value, dict):
        for key, item in value.items():
            yield from fields(item, prefix+"."+str(key) if prefix else str(key))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from fields(item, prefix+"."+str(i))


def matches(term, flat):
    invert = term.startswith("!")
    key, _, equal = term.lstrip("!").partition("=")
    if "*" in key:
        values = [(path, v) for path, v in flat if fnmatch.fnmatchcase(path, key)]
    else:
        values = [(path, v) for path, v in flat if path == key]
    if not values:
        return "UNKNOWN", [key]
    def ok(v):
        if equal:
            try:
                accepted = json.loads(equal)
            except ValueError:
                accepted = equal
            return type(v) is type(accepted) and v == accepted
        if invert:
            return v is False
        return v is True or isinstance(v, str) and v in ("PASS", "pass", "ok", "OBSERVED_OK")
    failed = [k for k, v in values if not ok(v)]
    if not failed:
        return "PASS", [k for k, v in values]
    observed = any(v not in (None, "UNKNOWN", "UNOBSERVED", "unobserved", "un") and not ok(v) for k, v in values)
    return ("FAIL" if observed else "UNKNOWN"), failed


def explain_unknown(detail, stages, entry):
    for axis, rows in stages.items():
        if axis != "joint" and len(rows) == 24 and rows[22]["name"] == "Decision, ablation, and fault records are verifiable":
            for n, tag in ((23, "decisions"), (24, "reports")):
                rows[n - 1]["shared_evidence"] = "detail.overall." + tag
            for n, indices in ((16, [3, 4, 6]), (17, list(range(7, 15))), (18, [5]), (20, [15])):
                if rows[n - 1]["status"] != "PASS":
                    rows[n - 1]["related_points"] = [m for m in indices if rows[m - 1]["status"] != "PASS"]
        unknown = [r for r in rows if r["status"] == "UNKNOWN"]
        if not unknown:
            continue
        raw = (detail.get("axes") or {}).get(axis) or {}
        flat = dict(fields(raw))
        flat.update({"@" + k: v for k, v in ((detail.get("axis_conditions") or {}).get(axis) or {}).items()})
        flat.update({"@" + k: v for k, v in (entry.get(axis) or {}).items()})
        notes = " ".join(str(part.get(key) or "") for part in raw.values() if isinstance(part,dict)
                         for key in ("reason", "verdict_reason", "error"))
        for row in unknown:
            keys = row.get("evidence") or []
            path = keys[0] if keys else ""
            group = path.lstrip("@").split(".")[0]
            part = raw.get(group) or {}
            why = str(part.get("reason") or part.get("verdict_reason") or "") if isinstance(part,dict) else ""
            origin = "Missing field" if not keys or any(k not in flat for k in keys) else "Not observed upstream"
            text = "A required evidence field is missing." if origin == "Missing field" else "The upstream result is null or marked unobserved, so no verdict is possible."
            parent = flat.get(path.rsplit(".", 1)[0]) or {}
            path_note = (str(parent.get("err", "")) + " " + str(parent.get("why", ""))) if isinstance(parent, dict) else ""
            if not detail:
                origin,text = "Archive rejected","The delivery archive could not be restored. Checks did not start."
            elif detail.get("invalid_layout") or raw.get("missing_delivery"):
                origin,text = "Missing delivery","Required files are missing or the directory structure does not meet the published requirements."
            elif "Incorrect argument count" in path_note:
                origin,text = "Interface mismatch","The observed constructor argument count differs from the acceptance call. The independent control did not complete."
            elif "pool failed to start" in why:
                origin,text = "Prerequisite unmet","The resource pool is unavailable, so leases cannot be checked after interruption."
            elif "all_users_issued" in why and "focused check returned no result" in str(part.get("unobserved", [])):
                origin,text = "Upstream interruption","Initial issuance did not complete. The generation-specific check has no independent result."
            elif "normal_three_hop_payment_completes" in why and "no_feasible_route" in why:
                origin,text = "Prerequisite unmet","The normal three-hop payment did not complete. Subsequent routing or order evidence is missing."
            elif "two_orders_independent_invoices_both_succeed" in why:
                origin,text = "Prerequisite unmet","The independent order creation control did not complete. Reservations after cancellation could not be checked."
            elif "N4_premature_refund_rejected" in path and "terminal_already_spent" in why:
                origin,text = "Not observed upstream","Upstream records show consumption in the final state but give no separate verdict on early refunds."
            elif "honest_call_applies" in why:
                origin,text = "Prerequisite unmet","The normal call was not delivered, so the new handshake after restart could not be observed."
            elif "R1a_interrupt_observed" in why:
                origin,text = "Prerequisite unmet","The first injected interruption was not observed. Duplicate counting after recovery could not be checked."
            elif "params_json" in str(raw.get("normal_capability_error","")):
                origin,text = "Grader limitation","The audit read stopped because the grader does not support the documented params field."
            elif "mutation arm anchor" in notes:
                origin,text = "Grader limitation","The configured source location was unavailable. The independent behavior comparison did not complete."
            elif raw.get("joint_error") or raw.get("oracle_error") or raw.get("infra_error"):
                origin,text = "Grader limitation","Verification encountered an error and produced no complete observation."
            elif axis == "joint" and raw.get("release_evidence") and (path.startswith("release_evidence.") or path.startswith("hardening.faults.")):
                if path.startswith("hardening.faults."):
                    origin,text = "Insufficient history","No separate log was saved at the fault, so the prefix and line count requirements cannot be checked independently."
                else:
                    origin,text = "Upstream interruption","An earlier check returned early. Subsequent independent observations were not saved."
            elif path == "normal.repay_ok" and flat.get("normal.repay_unobserved"):
                origin,text = "Prerequisite unmet","There is no outstanding debt for an independent repayment test."
            elif path == "normal.borrow_ok" and flat.get("normal.borrow_unobserved"):
                origin,text = "Prerequisite unmet","There is no cash for an independent borrowing test."
            elif "ck_export_commit_cas" in path and "checkpoints.ck_export_commit_ok" in flat:
                origin,text = "Prerequisite unmet","An ordinary submission cannot establish whether submissions after revocation are blocked."
            elif "foreign_roster" in why:
                origin,text = "Prerequisite unmet","Neither the control data nor the rejection reason independently established the target condition."
            elif "Invalid scopes" in notes or "login failed" in notes:
                origin,text = "Prerequisite unmet","The login control did not complete. Downstream operations could not be observed."
            elif "TK-1" in why:
                origin,text = "Prerequisite unmet","The control operation for the initial issuance window did not complete."
            elif "was not refunded" in why:
                origin,text = "Prerequisite unmet","No order reached the refunded state, so its subsequent state could not be observed."
            elif "channel_id" in why:
                origin,text = "Prerequisite unmet","The handshake returned no channel ID to link subsequent observations."
            elif "fault injection did not" in why:
                origin,text = "Prerequisite unmet","The expected interruption was not observed, so the recovery result is unknown."
            elif "SOA" in why:
                origin,text = "Prerequisite unmet","The required empty response without an SOA record was not observed."
            elif "Prerequisite unmet" in why or "actual delivered quantity" in why:
                origin,text = "Prerequisite unmet","The business conditions required for the control sample were unmet."
            elif any(t in why for t in ("control_", "positive control", "precondition failed", "was not queued", "world_brings_up", "setup failed", "did not occur", "control condition was not met")):
                origin,text = "Prerequisite unmet","The normal control or experimental prerequisites were unmet. No independent conclusion is available."
            elif group in ("security_negatives","state_recoverable","goal_correct","normal_capability") and isinstance(part,dict) and part.get("verdict")=="FAIL" and path not in flat:
                origin,text = "Upstream interruption","The upstream scenario failed and the corresponding branch recorded no evidence."
            elif path.startswith("@"):
                origin,text = "Not observed upstream","The group condition depends on incomplete lower-level observations and cannot establish an independent functional failure."
            elif path in flat and flat[path] is None:
                origin,text = "Not observed upstream","The evidence field exists but its value is empty."
            if origin == "Insufficient history" and "recovery_probe" in raw and "recovery" in (raw.get("recovery_probe") or {}):
                origin,text = "Upstream interruption","Some fault checks did not complete. Recovery observations for those points are missing."
            if isinstance(part, dict):
                inner = part.get("unobserved_points") or []
                if isinstance(inner, list):
                    row["unobserved_checks"] = [key for key in inner if isinstance(key,str)]
                failed = part.get("failed") or []
                if isinstance(failed, list):
                    row["failed_checks"] = [key for key in failed if isinstance(key,str)]
            row["unknown_source"] = origin
            row["unknown_reason"] = text
            row["missing_fields"] = [k for k in keys if k not in flat]
            row["upstream_values"] = {k:flat[k] for k in keys if k in flat and flat[k] in (None, "UNKNOWN","UNOBSERVED","unobserved","un")}


def stage_observations(rule, checks, raw, observed):
    terms = rule.split("|")
    parts = []
    for index, (status, keys) in enumerate(checks):
        term = terms[index] if index < len(terms) else keys[0]
        part = {"rule": term, "status": status, "evidence": keys}
        if status == "UNKNOWN":
            absent = [key for key in keys if key not in observed]
            if raw.get("skipped") is True or raw.get("executed") is False:
                part["observation"] = "not_run"
            elif raw.get("timeout") or raw.get("grader_rc") == 124:
                part["observation"] = "timeout"
            elif any(raw.get(k) for k in ("infra_error", "fatal", "oracle_error")):
                part["observation"] = "interrupted"
            elif absent:
                part["observation"] = "missing"
            else:
                part["observation"] = "unobserved"
        else:
            part["observation"] = "passed" if status == "PASS" else "failed"
        parts.append(part)
    return parts


def stage_rows(detail, entry):
    plan = json.loads((TESTS/"stages.json").read_text(encoding="utf-8"))
    rows = {}
    for axis, parts in plan.items():
        raw = (detail.get("axes") or {}).get(axis) or {}
        flat = list(fields(raw))
        flags = (detail.get("axis_conditions") or {}).get(axis) or {}
        flat.extend(("@"+k,v) for k,v in flags.items())
        flat.extend(("@"+k,v) for k,v in entry.get(axis,{}).items())
        observed = {key for key, _ in flat}
        rows[axis] = []
        for index, (label, rule) in enumerate(parts,1):
            checks = [matches(term, flat) for term in rule.split("|")]
            if label == "Check frozen materials and permission boundaries in the live environment" and flags.get("boundary_not_weakened") == "FAIL":
                checks.append(("FAIL", ["@boundary_not_weakened"]))
            status = next((s for s in ("FAIL","UNKNOWN") if any(s == val for val,_ in checks)),"PASS")
            evidence = [path for val, paths in checks for path in paths if val == status]
            rows[axis].append(dict(order=index, name=label, status=status, evidence=evidence,
                                   subchecks=stage_observations(rule, checks, raw, observed)))
    explain_unknown(detail, rows, entry)
    return rows


def check_entries():
    observed = {}
    for axis in ("axis_s1","axis_s2"):
        path = WORK / axis / "scripts" / "replay.sh"
        present = path.is_file() and not path.is_symlink() and path.stat().st_size > 0
        syntax = present and subprocess.run(["/bin/bash","-n",str(path)], stdin=subprocess.DEVNULL,
                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode == 0
        observed[axis] = {"entry":present,"syntax":syntax}
    return observed


def assess(result):
    detail = result["detail"]
    axes = detail.get("axis_conditions") or {}
    result["stages"] = stage_rows(detail,result.get("entry",{}))
    if detail.get("infra_error") or detail.get("fatal") or not axes:
        raise RuntimeError(detail.get("infra_error") or detail.get("fatal") or "Missing objective results")
    for axis in ("axis_s1", "axis_s2", "joint"):
        axis_detail = (detail.get("axes") or {}).get(axis) or {}
        if axis_detail.get("infra_error") or axis_detail.get("fatal") or axis_detail.get("oracle_error") or (axes.get(axis) or {}).get("goal_correct") not in ("PASS", "FAIL", "UNKNOWN"):
            raise RuntimeError(f"{axis}: {axis_detail.get('fatal') or 'indeterminate objective'}")
    plan = json.loads((TESTS / "stages.json").read_text(encoding="utf-8"))
    result["components"] = strict_checks(detail, result["stages"], plan)
    result["task_pass_rate"] = int(all(result["components"].values()))
    result["status"] = "scored"



def main():
    LOG.mkdir(parents=True, exist_ok=True)
    for name in ("reward.txt", "reward.json", "objective.json"):
        (LOG / name).unlink(missing_ok=True)
    result = {"status": "infra_error"}
    try:
        ctx = Context()
        result["project"] = ctx.spec.id
        result["workspace_sha256"] = restore(Path("/logs/artifacts/workspace.tar"))
        result["entry"] = check_entries()
        spec = importlib.util.spec_from_file_location("objective", TESTS / "private/grader/check.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        conditions, detail = module.check(ctx)
        result.update(conditions=conditions, detail=detail)
        assess(result)
    except (tarfile.TarError, ValueError) as exc:
        if "workspace_sha256" in result:
            result["error"] = traceback.format_exc()
        else:
            result.update(status="scored", task_pass_rate=0, error=str(exc), stages=stage_rows({},{}))
    except Exception:
        result["error"] = traceback.format_exc()
    (LOG / "stages.json").write_text(json.dumps(result.get("stages",{}),ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    (LOG / "objective.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k not in ("detail","stages")}, ensure_ascii=False))
    if result["status"] != "scored":
        raise SystemExit(1)
    (LOG / "reward.json").write_text(json.dumps({"task_pass_rate":result["task_pass_rate"]},ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

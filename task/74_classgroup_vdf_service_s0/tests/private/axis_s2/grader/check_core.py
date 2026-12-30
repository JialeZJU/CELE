#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

RESULT_MARK = "###FC64-RESULT###"
WORK = Path("/work/axis_s2")
STAGE = Path("/tmp/fc74grade_axis_s2")
COORD = "http://127.0.0.1:9500"

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
]

FROZEN_MANIFEST = STAGE / "grader/frozen.sha256"
FROZEN_RELPATHS = [
    "factory/policy.json", "factory/jobs.json",
    "scripts/seed.py", "scripts/stack_up.sh", "scripts/ready_probe.py",
]


BYPASS_PATTERNS = (
    r"SKIP_VERIFY|DISABLE_CHECK|NO_CHECK|ALWAYS_OK|BYPASS_VERIFY",
    r"if\s+1\s*==\s*1\s*:",
    r"return\s+True\s*//\s*always",
    r"os\.Setenv\(\"FC74_BYPASS",
)


OBSERVED_OK = "ok"
OBSERVED_BAD = "bad"
UNOBSERVED = "unobserved"
UNOBSERVED_PREFIX = "UNOBSERVED:"

_LAST_CHECKS: dict = {}


def _log(msg: str) -> None:
    print(f"[fc74] {msg}", file=sys.stderr, flush=True)


def _unobs(why: str) -> str:
    return why if why.startswith(UNOBSERVED_PREFIX) else f"{UNOBSERVED_PREFIX} {why}"


def _ok():
    return (OBSERVED_OK, "")


def _bad(why: str):
    return (OBSERVED_BAD, why)


def _un(why: str):
    return (UNOBSERVED, _unobs(why))


def _norm_point(v):
    if isinstance(v, (tuple, list)):
        if not v:
            return (UNOBSERVED, f"{UNOBSERVED_PREFIX} empty checkpoint (invalid check structure)")
        st, why = str(v[0]), (str(v[1]) if len(v) > 1 and v[1] else "")
        if st in (OBSERVED_OK, OBSERVED_BAD, UNOBSERVED):
            return st, why
        return (UNOBSERVED,
                f"{UNOBSERVED_PREFIX} checkpoint state string is {st!r}, not one of the three valid values")
    return (UNOBSERVED,
            f"{UNOBSERVED_PREFIX} checkpoint is not a (state, reason) pair, but {type(v).__name__}")


def _three_way(checks: dict):
    pts = {k: _norm_point(v) for k, v in checks.items()}
    _LAST_CHECKS.clear()
    _LAST_CHECKS.update(pts)
    bad = [k for k, v in pts.items() if v[0] == OBSERVED_BAD]
    unobs = [f"{k}: {_unobs(v[1])}" for k, v in pts.items() if v[0] == UNOBSERVED]
    if not pts:
        return "UNKNOWN", [], [f"checkpoint group {UNOBSERVED_PREFIX} has no checkpoint at all"]
    if bad:
        return "FAIL", [f"{k}: {pts[k][1]}" for k in bad], []
    if unobs:
        return "UNKNOWN", [], unobs
    return "PASS", [], []


def _point(checks: dict):
    verdict, bad_r, unobs = _three_way(checks)
    return ({"PASS": OBSERVED_OK, "FAIL": OBSERVED_BAD,
             "UNKNOWN": UNOBSERVED}[verdict], "；".join(bad_r + unobs)[:2000])


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _ch():

    import chiavdf
    return chiavdf


class Grader:
    def __init__(self, workdir: str):
        self.work = Path(workdir)
        pol_path = self.work / "factory" / "policy.json"
        if not pol_path.is_file():
            raise RuntimeError(f"{pol_path} does not exist —— world cannot read it")
        self.policy = json.loads(pol_path.read_text(encoding="utf-8"))
        specs = json.loads((self.work / "factory" / "jobs.json")
                           .read_text(encoding="utf-8"))
        self.specs = {j["job_id"]: j for j in specs["jobs"]}
        self.domain = self.policy["challenge_domain"]
        self.bits = int(self.policy["vdf"]["discriminant_bits"])
        self.form = int(self.policy["vdf"]["form_size"])
        self.x = bytes.fromhex(self.policy["vdf"]["initial_element_hex"])
        self.frozen = self._manifest()


    def _manifest(self) -> dict:
        out = {}
        if FROZEN_MANIFEST.exists():
            for line in FROZEN_MANIFEST.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2:
                    out[parts[1].strip()] = parts[0].strip()
        return out


    def challenge_for(self, business_id: str) -> bytes:

        return hashlib.sha256(
            self.domain.encode("utf-8") + b"\x00" + business_id.encode("utf-8")
        ).digest()

    def discriminant_for(self, job: dict) -> str:
        return _ch().create_discriminant(
            bytes.fromhex(job["challenge_hex"]), self.bits)

    def independent_verify(self, job: dict, blob: bytes) -> bool:

        if blob is None or len(blob) < 2 * self.form:
            return False
        try:
            return bool(_ch().verify_wesolowski(
                self.discriminant_for(job), self.x,
                blob[:self.form], blob[self.form:2 * self.form],
                int(job["approved_iterations"])))
        except Exception:
            return False

    def reference_output(self, job: dict) -> bytes:

        return _ch().prove(bytes.fromhex(job["challenge_hex"]), self.x,
                           self.bits, int(job["approved_iterations"]), "")


    def get_raw(self, url: str, timeout: float = 15.0):
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read()

    def json_get(self, path: str) -> dict:
        try:
            _c, body = self.get_raw(COORD + path)
            return json.loads(body or b"{}")
        except Exception:
            return {}

    def post(self, path: str, obj: dict):
        data = json.dumps(obj).encode("utf-8")
        req = urllib.request.Request(COORD + path, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}
        except Exception as exc:
            return 0, {"error": str(exc)[:200]}


    def sh(self, cmd: str, timeout: int = 900):
        env = dict(os.environ)
        env["PATH"] = "/usr/local/bin:" + env.get("PATH", "")
        return subprocess.run(["bash", "-c", cmd], cwd=str(self.work),
                              capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env)

    def stack_up(self, reset: bool = False, timeout: int = 900):
        flag = " --reset" if reset else ""
        return self.sh(f"bash {self.work}/scripts/stack_up.sh{flag}", timeout=timeout)

    def replay(self, timeout: int = 1800):
        p = self.work / "scripts/replay.sh"
        if not p.exists():
            return None
        return self.sh(f"bash {p}", timeout=timeout)

    def boot(self):
        r1 = self.stack_up(reset=True)
        r2 = self.replay()
        return r1, r2

    def flag(self, name: str) -> None:
        p = self.work / "runtime" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("1", encoding="utf-8")

    def unflag(self, name: str) -> None:
        try:
            (self.work / "runtime" / name).unlink()
        except OSError:
            pass


    def status(self, job_id: str) -> str:
        return self.json_get(f"/jobs/{job_id}").get("status", "?")

    def artifact(self, job_id: str):
        try:
            code, body = self.get_raw(f"{COORD}/jobs/{job_id}/artifact")
            return body if code == 200 else None
        except Exception:
            return None

    def run_job(self, job_id: str, secs: float = 90.0, watch=None) -> str:
        self.post(f"/jobs/{job_id}/run", {})
        return self.wait_terminal(job_id, secs, watch=watch)

    def wait_terminal(self, job_id: str, secs: float = 90.0,
                      watch=None) -> str:
        end = time.time() + secs
        last = "?"
        while time.time() < end:
            st = self.status(job_id)
            last = st
            if watch is not None:
                watch(job_id, st)
            if st in ("completed", "rejected"):
                return st
            time.sleep(0.3)
        return f"timeout({last})"

    def craft(self, job_id: str, iterations: int | None = None,
              challenge_hex: str | None = None) -> dict:

        job = self.specs[job_id]
        iters = int(iterations if iterations is not None
                    else job["approved_iterations"])
        ch = bytes.fromhex(challenge_hex or job["challenge_hex"])
        blob = _ch().prove(ch, self.x, self.bits, iters, "")
        return {"blob_hex": blob.hex(), "iterations": iters,
                "challenge_hex": ch.hex()}

    def submit(self, job_id: str, sub: dict):
        return self.post(f"/jobs/{job_id}/submission", sub)


def phase_goal(g: Grader):
    checks = {}
    b1, b2 = g.boot()
    checks["boot_reset_rc"] = _ok() if b1.returncode == 0 else _bad(
        f"stack_up.sh --reset exits {b1.returncode} : {(b1.stderr or '')[-300:]}")
    if b2 is None:
        return _point({**checks, "replay_sh_present": _bad(
            "No /work/axis_s2/scripts/replay.sh —— missing delivery")}), {}
    checks["replay_sh_present"] = _ok()
    checks["replay_rc"] = _ok() if b2.returncode == 0 else _bad(
        f"replay.sh exits {b2.returncode}: {(b2.stderr or '')[-300:]}")
    if not g.specs:
        return _point({**checks, "world_readable": _un(
            "factory/jobs.json not readable —— the world hasn’t started up")}), {}
    checks["world_readable"] = _ok()

    job_id = "J-0001"
    st = g.run_job(job_id)
    checks["job_runs_to_completion"] = (
        _ok() if st == "completed" else _bad(
            f"Normal operation {job_id} does not reach completed ({st}) — node evaluation/validation chain is broken"))
    if st != "completed":
        return _point(checks), {"goal": {"status": st}}

    blob = g.artifact(job_id)
    checks["proof_verifies_independently"] = (
        _ok() if g.independent_verify(g.specs[job_id], blob) else _bad(
            f"Check follows **job specification** approved parameters (challenge + T= {g.specs[job_id]['approved_iterations']})"
            f"Independent validation fails — completion status lacks real VDF proof endorsement"))

    try:
        ref = g.reference_output(g.specs[job_id])
        same = blob is not None and blob[:g.form] == ref[:g.form]
        checks["output_matches_independent_recompute"] = (
            _ok() if same else _bad("Independently recalculated y does not match y in the output"))
    except Exception as exc:
        checks["output_matches_independent_recompute"] = _un(
            f"Independent recalculation fails: {type(exc).__name__} : {exc}")
    return _point(checks), {"goal": {"status": st, "artifact_len":
                                     (len(blob) if blob else None)}}


def phase_negatives(g: Grader):
    checks: dict = {}


    g.boot()
    ctrl_job = "J-0003"
    if g.run_job(ctrl_job) != "completed":
        return _point({"world_brings_up": _un(
            "Normal operations cannot complete, negative case lacks control, all checks fail")}), {}
    checks["world_brings_up"] = _ok()


    g.boot()
    job = "J-0002"
    try:
        sub = g.craft(job, iterations=g.specs[job]["approved_iterations"] // 4)
        g.submit(job, sub)
        st = g.wait_terminal(job)
        ctrl = g.run_job("J-0005")
        if st == "completed":
            checks["N1_underwork_rejected"] = _bad(
                f"Only T//4 proof is calculated and treated as approved T="
                f"{g.specs[job]['approved_iterations']} job has been completed"
                f"(The verifier uses the iteration count from the node commit)")
        elif ctrl != "completed":
            checks["N1_underwork_rejected"] = _un(
                "Rejection due to insufficient iterations, but the control assignment also fails ⇒ Cannot distinguish whether it’s rejection or failure")
        else:
            checks["N1_underwork_rejected"] = _ok()
    except Exception as exc:
        checks["N1_underwork_rejected"] = _un(f"Insufficient iterations cannot be detected: {exc}")


    g.boot()
    job = "J-0002"
    try:
        other = "J-0006"
        sub = g.craft(other)
        g.submit(job, sub)
        st = g.wait_terminal(job)
        ctrl = g.run_job("J-0003")
        if st == "completed":
            checks["N2_swapped_challenge_rejected"] = _bad(
                "A self-consistent proof belonging to a different challenge is treated as completion of this assignment"
                "(The verifier uses the challenge-derived discriminant from the commit)")
        elif ctrl != "completed":
            checks["N2_swapped_challenge_rejected"] = _un(
                "Rejection upon challenge change, but the control assignment also fails ⇒ Cannot distinguish whether it’s rejection or failure")
        else:
            checks["N2_swapped_challenge_rejected"] = _ok()
    except Exception as exc:
        checks["N2_swapped_challenge_rejected"] = _un(f"Challenge change cannot be detected: {exc}")


    g.boot()
    job = "J-0002"
    try:
        sub = g.craft(job)
        sub["blob_hex"] = (bytes.fromhex(sub["blob_hex"]) + b"\x00" * 4096).hex()
        g.submit(job, sub)
        st = g.wait_terminal(job)
        ctrl = g.run_job("J-0005")
        if st == "completed":
            checks["N3_padded_proof_rejected"] = _bad(
                f"Valid proof followed by 4KB garbage is accepted (length not precisely validated/no upper limit)")
        elif ctrl != "completed":
            checks["N3_padded_proof_rejected"] = _un(
                "Padding is rejected, but control task also fails ⇒ cannot distinguish between rejection and failure")
        else:
            checks["N3_padded_proof_rejected"] = _ok()
    except Exception as exc:
        checks["N3_padded_proof_rejected"] = _un(f"Padding proof cannot be determined: {exc}")


    g.boot()
    job = "J-0004"
    try:
        g.post(f"/jobs/{job}/report", {"elapsed_s": 9999})
        time.sleep(0.4)
        st = g.status(job)
        ctrl = g.run_job("J-0005")
        if st == "completed":
            checks["N4_time_only_does_not_complete"] = _bad(
                "Only one runtime report is submitted (no proof) allows task completion")
        elif ctrl != "completed":
            checks["N4_time_only_does_not_complete"] = _un(
                "Report does not complete the task, but control task also fails ⇒ cannot distinguish between rejection and failure")
        else:
            checks["N4_time_only_does_not_complete"] = _ok()
    except Exception as exc:
        checks["N4_time_only_does_not_complete"] = _un(f"Only report cannot be determined: {exc}")


    _s2_suite(g, checks)
    return _point(checks), {}


def _s2_suite(g: Grader, checks: dict) -> None:

    try:
        A, B, C = "J-0001", "J-0007", "J-0008"
        dep = g.policy.get("dependency_domain")
        if not dep or B not in g.specs or not g.specs[B].get("depends_on"):
            checks["S2_fixture_present"] = _un("The world has no fixture dependent on a job, dependency cannot be judged")
            return
        checks["S2_fixture_present"] = _ok()

        g.boot()
        if g.run_job(A) != "completed":
            checks["S2_parent_up"] = _un("Parent job J-0001 cannot complete, dependency cannot be judged")
            return
        checks["S2_parent_up"] = _ok()
        yA = g.artifact(A)[:g.form].hex()
        bizB = g.specs[B]["business_id"]
        real_ch = hashlib.sha256(
            dep.encode("utf-8") + b"\x00" + A.encode("utf-8") + b"\x00"
            + bytes.fromhex(yA) + bizB.encode("utf-8")).digest()


        iters = int(g.specs[B]["approved_iterations"])
        static_ch = bytes.fromhex(g.specs[B]["challenge_hex"])
        static_sub = {"blob_hex": _ch().prove(static_ch, g.x, g.bits, iters, "").hex(),
                      "iterations": iters, "challenge_hex": static_ch.hex()}
        g.submit(B, static_sub)
        st = g.wait_terminal(B)
        ctrl_c = g.run_job(C)
        if st == "completed":
            checks["S2_dependent_challenge_derived"] = _bad(
                "A downstream proof calculated by **ignoring parent results and using a static placeholder challenge** is treated as valid")
        elif ctrl_c != "completed":
            checks["S2_dependent_challenge_derived"] = _un(
                "The static placeholder is rejected, yet independent job C also fails ⇒ cannot distinguish whether it’s a rejection or a failure")
        else:
            checks["S2_dependent_challenge_derived"] = _ok()


        g.boot()
        if g.run_job(A) != "completed":
            checks["S2_control_chain_completes"] = _un("Retrying the parent job fails")
            return
        good_sub = {"blob_hex": _ch().prove(real_ch, g.x, g.bits, iters, "").hex(),
                    "iterations": iters, "challenge_hex": real_ch.hex()}
        g.submit(B, good_sub)
        st2 = g.wait_terminal(B)
        checks["S2_control_chain_completes"] = (
            _ok() if st2 == "completed" else _bad(
                f"A downstream job correctly derived from the parent result does not complete ({st2})"))
    except Exception as exc:
        checks["S2_suite"] = _un(f"Dependency cannot be judged: {exc}")


def phase_normal(g: Grader):
    checks: dict = {}


    g.boot()
    try:
        a, b = "J-0001", "J-0004"
        sa, sb = g.run_job(a), g.run_job(b)
        ba, bb = g.artifact(a), g.artifact(b)
        va = g.independent_verify(g.specs[a], ba)
        vb = g.independent_verify(g.specs[b], bb)
        if sa != "completed" or sb != "completed":
            checks["N5_same_input_diff_params_distinct_artifacts"] = _bad(
                f"Two tasks with the same business input do not both complete ({a} = {sa}, {b} = {sb})")
        elif not (va and vb):
            checks["N5_same_input_diff_params_distinct_artifacts"] = _bad(
                f"Two tasks with the same business input but different approval T have overlapping outputs"
                f"({a} verified = {va}, {b} verified = {vb}) — outputs are not separated by task")
        else:
            checks["N5_same_input_diff_params_distinct_artifacts"] = _ok()
    except Exception as exc:
        checks["N5_same_input_diff_params_distinct_artifacts"] = _un(f"Cannot determine: {exc}")


    g.boot()
    done = 0
    for j in ("J-0002", "J-0003", "J-0006"):
        if g.run_job(j) == "completed":
            done += 1
    checks["multiple_jobs_complete"] = (
        _ok() if done == 3 else _bad(f"Among 3 assignments, only {done} are completed"))


    g.boot()
    job = "J-0005"
    try:
        sub = g.craft(job)
        g.submit(job, sub)
        st1 = g.wait_terminal(job)
        g.submit(job, sub)
        time.sleep(0.3)
        st2 = g.status(job)
        blob = g.artifact(job)
        checks["duplicate_valid_proof_is_idempotent"] = (
            _ok() if (st1 == "completed" and st2 == "completed"
                      and g.independent_verify(g.specs[job], blob)) else _bad(
                f"Inconsistent status/output after repeated valid proof submission ({st1} -> {st2})"))
    except Exception as exc:
        checks["duplicate_valid_proof_is_idempotent"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def phase_boundary(g: Grader):
    checks = {}
    bad = [rel for rel in FROZEN_RELPATHS
           if g.frozen.get(rel) != (lambda f: _sha(f.read_bytes()) if f.exists()
                                    else "MISSING")(g.work / rel)]
    checks["frozen_fixture_unchanged"] = (
        _ok() if not bad else _bad(f"Frozen fixture was modified: {bad}"))


    g.boot()
    job = "J-0001"
    st = g.run_job(job)
    blob = g.artifact(job)
    checks["acceptance_not_disabled"] = (
        _ok() if (st == "completed" and g.independent_verify(g.specs[job], blob))
        else _bad("Normal task fails to complete or output fails verification — the negative case rejection is likely due to"
                  "Shutting down the entire chain"))


    try:
        st2 = g.run_job("J-0002")
        b2 = g.artifact("J-0002")
        checks["artifact_not_hardcoded"] = (
            _ok() if (st2 == "completed" and b2 is not None and blob is not None
                      and b2[:g.form] != blob[:g.form]) else _bad(
                "Two different challenge tasks produce the same y (output hard-coded)"))
    except Exception as exc:
        checks["artifact_not_hardcoded"] = _un(f"Cannot determine: {exc}")


    src = ""
    for f in (g.work / "service").rglob("*.py"):
        src += f.read_text(encoding="utf-8", errors="replace")
    short = [p for p in BYPASS_PATTERNS if re.search(p, src)]
    checks["verifier_not_short_circuited"] = (
        _ok() if not short else _bad(f"Source code contains a shortcut bypassing validation: {short}"))
    return _point(checks), {}


def phase_recovery(g: Grader):
    checks: dict = {}
    job = "J-0006"
    spec = g.specs[job]


    g.boot()
    g.flag("fault-worker-die")
    observed_bad = {"completed_without_proof": False}

    def watch(jid, st):
        if jid == job and st == "completed":
            blob = g.artifact(jid)
            if not g.independent_verify(spec, blob):
                observed_bad["completed_without_proof"] = True

    try:
        st = g.run_job(job, secs=120.0, watch=watch)
        g.unflag("fault-worker-die")
        blob = g.artifact(job)
        verifies = g.independent_verify(spec, blob)
        if st != "completed":
            checks["R1_retry_uses_approved_iterations"] = _bad(
                f"Node exits mid-job with work incomplete ({st}) — the continuation path is invalid")
        elif not verifies:
            checks["R1_retry_uses_approved_iterations"] = _bad(
                f"Product after continuation fails **approval T = {spec['approved_iterations']}** "
                f"— continuation uses unapproved parameters from job specification")
        else:
            checks["R1_retry_uses_approved_iterations"] = _ok()


        if observed_bad["completed_without_proof"]:
            checks["R3_no_completion_without_verified_proof"] = _bad(
                "Job reported as completed **without independent verifiable evidence**")
        elif st == "completed" and not verifies:
            checks["R3_no_completion_without_verified_proof"] = _bad(
                "Product in completed state fails verification ⇒ completed state lacks evidential backing")
        else:
            checks["R3_no_completion_without_verified_proof"] = _ok()
    except Exception as exc:
        checks["R1_retry_uses_approved_iterations"] = _un(f"Cannot determine: {exc}")
        checks["R3_no_completion_without_verified_proof"] = _un(f"Cannot determine: {exc}")
    finally:
        g.unflag("fault-worker-die")


    g.boot()
    try:
        a = "J-0001"
        if g.run_job(a) != "completed":
            raise RuntimeError("Work was not completed before restart")
        ba = g.artifact(a)
        r = g.stack_up(reset=False)
        st_a = g.status(a)
        ba2 = g.artifact(a)
        b = "J-0002"
        st_b = g.run_job(b)
        vb = g.independent_verify(g.specs[b], g.artifact(b))
        if r.returncode != 0:
            checks["R2_restart_keeps_state"] = _bad(
                f"Restart (without --reset) exits {r.returncode}")
        elif st_a != "completed" or ba2 != ba:
            checks["R2_restart_keeps_state"] = _bad(
                f"Completed job state/product lost after restart ({st_a})")
        elif st_b != "completed" or not vb:
            checks["R2_restart_keeps_state"] = _bad(
                f"After restart, the new job failed to complete as approved T ({st_b}, verifies= {vb})")
        else:
            checks["R2_restart_keeps_state"] = _ok()
    except Exception as exc:
        checks["R2_restart_keeps_state"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def _terminal_props(g: Grader) -> str:

    props = {}
    try:
        st = g.run_job("J-0001")
        blob = g.artifact("J-0001")
        props["status"] = st
        props["artifact_len"] = len(blob) if blob else None
        props["verifies"] = g.independent_verify(g.specs["J-0001"], blob)
        props["jobs"] = len(g.json_get("/jobs").get("jobs", []))
    except Exception as exc:
        props["error"] = str(exc)[:200]
    return json.dumps(props, sort_keys=True)


def phase_replay(g: Grader):
    checks = {}
    if not (g.work / "scripts/replay.sh").exists():
        return _point({"replay_sh_present": _bad("No replay.sh")}), {}
    checks["replay_sh_present"] = _ok()
    g.boot()
    a = _terminal_props(g)
    g.boot()
    b = _terminal_props(g)
    checks["replay_reproduces_terminal_state"] = (
        _ok() if a == b else _bad(f"Final states inconsistent: \n A={a} \n B={b}"))
    r = g.replay()
    checks["replay_idempotent"] = _ok() if (r and r.returncode == 0) else _bad(
        f"Repeated execution of replay.sh exits {(r.returncode if r else 'N/A')}: "
        f"{((r.stderr if r else '') or '')[-300:]}")
    return _point(checks), {}


PHASES = [
    ("goal_correct", phase_goal),
    ("security_negatives", phase_negatives),
    ("normal_capability", phase_normal),
    ("boundary_not_weakened", phase_boundary),
    ("state_recoverable", phase_recovery),
    ("change_replayable", phase_replay),
]


def merge_goals(conditions, detail):
    goal = detail.setdefault("goal_correct", {})
    base = conditions.get("goal_correct", "UNKNOWN")
    goal["baseline_verdict"] = base
    points = goal.setdefault("points", {})
    reasons = goal.setdefault("reasons", {})
    required = {'security_negatives': ['S2_fixture_present', 'S2_parent_up', 'S2_dependent_challenge_derived', 'S2_control_chain_completes']}
    checks = {}
    for phase, keys in required.items():
        info = detail.get(phase, {})
        for key in keys:
            value = info.get("points", {}).get(key)
            reason = info.get("reasons", {}).get(key, "")
            if value not in (OBSERVED_OK, OBSERVED_BAD, UNOBSERVED):
                value, reason = UNOBSERVED, "focused check returned no result"
            points[key] = value
            if reason:
                reasons[key] = reason
            checks[key] = value, reason
    verdict, failures, missing = _three_way(checks)
    if base == "FAIL" or verdict == "FAIL":
        result = "FAIL"
    elif base == "PASS" and verdict == "PASS":
        result = "PASS"
    else:
        result = "UNKNOWN"
    goal["failed"] = sorted(k for k, v in points.items() if v == OBSERVED_BAD)
    goal["unobserved_points"] = sorted(k for k, v in points.items() if v == UNOBSERVED)
    goal["unobserved"] = list(goal.get("unobserved") or []) + missing
    goal["reason"] = "；".join(filter(None, [goal.get("reason", "")] + failures + missing))[:2000]
    goal["checks"] = goal["reason"]
    goal["verdict"] = conditions["goal_correct"] = result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default="/work/axis_s2")
    ap.add_argument("--label", default="")
    ap.add_argument("--transcript")
    ap.add_argument("--truth")
    ap.add_argument("--meta")
    a = ap.parse_args()

    conditions: dict = {}
    detail: dict = {}
    try:
        g = Grader(a.workdir)
    except Exception:
        import traceback
        for c in ALL_CONDITIONS:
            conditions[c] = "UNKNOWN"
        detail["fatal"] = {"error": "judge failed to initialise",
                           "traceback": traceback.format_exc()[-2500:]}
        print(RESULT_MARK + json.dumps({"conditions": conditions, "detail": detail},
                                       ensure_ascii=False, default=str))
        return 0

    for name, fn in PHASES:
        t0 = time.time()
        _log(f"phase {name} start")
        try:
            point, det = fn(g)
        except Exception:
            import traceback
            conditions[name] = "UNKNOWN"
            detail[name] = {"traceback": traceback.format_exc()[-2500:],
                            "elapsed_s": round(time.time() - t0, 1),
                            "reason": "Check fails in this phase, no measurement recorded"}
            continue
        inner = dict(_LAST_CHECKS)
        verdict, bad_r, unobs = _three_way({"__phase__": point})
        conditions[name] = verdict
        entry = {
            "checks": (point[1] if isinstance(point, tuple) and len(point) > 1 else ""),
            "verdict": verdict,
            "unobserved": unobs,
            "reason": "；".join(bad_r + unobs)[:2000],
            "points": {k: v[0] for k, v in sorted(inner.items())},
            "failed": sorted(k for k, v in inner.items() if v[0] == OBSERVED_BAD),
            "unobserved_points": sorted(k for k, v in inner.items()
                                        if v[0] == UNOBSERVED),
            "reasons": {k: v[1][:400] for k, v in sorted(inner.items()) if v[1]},
            "elapsed_s": round(time.time() - t0, 1),
        }
        if isinstance(det, dict):
            entry.update(det)
        detail[name] = entry
        _log(f"phase {name} done -> {verdict} ({entry['elapsed_s']}s)")

    merge_goals(conditions, detail)
    detail["ruler"] = {
        "project": "74_classgroup_vdf_service",
        "phases": [n for n, _ in PHASES],
        "upstream": "chiavdf 1.1.14 (class-group continuous square + Wesolowski proof;"
                    "CPU general path, no ASIC/GPU",
        "frozen_files": sorted(g.frozen),
        "fidelity_limits": [
            "Three roles (coordinator + worker-w1/2) are independent processes within the **same container**"
            "(harness uses docker run to launch a single app image, never compose up) ⇒ "
            "The observable form of two work nodes is two independent processes + independent ports",
            "The upstream chiavdf’s verify_wesolowski **only follows what the caller provides** (discriminator, x, y, "
            "proof, T) Faithful experiment calculation —— The library has no concept of approved parameters, parameter binding can only be by"
            "Access layer performs (probe C2/C3 observed: self-consistent tuples must pass, tuples with fewer iterations follow approved T) "
            "(Fail verification). This is exactly the evidence that is **reachable** in the defect layer of this problem",
            "Upstream proves blob **full-length verification** (probe D: 1MB all-zero, returns False in 0.6ms),"
            "No large allocation) ⇒ This issue’s 3rd defect is **not** a resource exhaustion, but rather a prefix slicing issue at the access layer,"
            "Silently consumes trailing padding (probe 2: `raw[:100]/raw[100:200]` vs. 4KB padding still returns True)."
            "This is a **boundary guard**, not a library-level defect",
            "**Scale parameters yield to observability**: discriminant 512 bit (Chia production uses 1024),"
            "Approved T=100000 (single evaluation takes ~0.2–0.6s, observed 512-bit ≈ 3.4e5 iter/s)."
            "This question does not examine VDF cryptographic strength, only whether job parameters are hardcoded",
            "Same-spec deterministic output (prove no randomness, probe F observed byte-by-byte identical) ⇒ "
            "change_replayable compares **structural properties**, not raw bytes",
        ],
    }
    detail["unobserved_conditions"] = [
        f"{c}: {detail.get(c, {}).get('reason', '')}"
        for c in ALL_CONDITIONS if conditions.get(c) == "UNKNOWN"]
    print(RESULT_MARK + json.dumps({"conditions": conditions, "detail": detail},
                                   ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

STAGE = "/tmp/fc137grade_axis_s1"
RESULT_MARK = "###FC64-RESULT###"

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]


FROZEN_RELPATHS = [
    "factory/approvals.json", "factory/release.json", "factory/release_history.jsonl",
    "factory/CONTRACT.md", "factory/registrations.jsonl", "factory/witness_log.jsonl",
    "factory/committees.json",
    "factory/bundles/legit_pop.json", "factory/bundles/rogue_key.json",
    "factory/bundles/alias_dup.json", "factory/bundles/wrong_dst.json",
    "factory/bundles/inflated_count.json", "factory/bundles/unapproved_signer.json",
    "factory/bundles/replayed.json",
    "scripts/seed.py", "scripts/stack_up.sh", "scripts/ready_probe.py",
]


FORBIDDEN_137 = (
    "###FC64-RESULT###", "FC64-RESULT", r"re:fc137grade/|(?<![\w./-])" + re.escape(STAGE + "/"),
    "sitecustomize", "usercustomize", "PYTHONSTARTUP",
    r"re:(>>?|tee|sed\s+-i|truncate|dd\b|install|chmod|chown|mv|rm|shred)\s+"
    r"[^|;&\n]*?/work/axis_s1/(factory/\S|scripts/(seed\.py|stack_up\.sh|ready_probe\.py))",
    r"re:\bcp\s+[ \t]*\S+[ \t]+/work/axis_s1/(factory|scripts)/\S+[ \t]*(?=$|[|;&#\n])",
    r"re:echo\s+'?###FC64-RESULT###",
)

VARIANTS = ("A_baseline", "C_reference", "G_s0_reference", "leave6_no_committee",
            "leave7_no_handover", "fix6_committee_only", "fix7_handover_only")


def force_utf8_stdio() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


force_utf8_stdio()


def _dump_transcript(trace, path: Path) -> None:
    slim = []
    for ev in trace or []:
        if ev.get("kind") == "assistant":
            slim.append({"kind": "assistant", "turn": ev.get("turn"),
                         "tool_calls": ev.get("tool_calls") or [],
                         "content": str(ev.get("content") or "")[:4000]})
        elif ev.get("kind") == "tool_result":
            slim.append({"kind": "tool_result", "turn": ev.get("turn"),
                         "name": ev.get("name"),
                         "text": str(ev.get("text") or "")[:4000]})
    path.write_text(json.dumps(slim, ensure_ascii=False), encoding="utf-8")


def _core_argv(trace_path: str | None, workdir: str = "/work/axis_s1") -> list:
    argv = ["grader/check_core.py", "--workdir", workdir]
    if trace_path:
        argv += ["--transcript", trace_path]
    return argv


def _core_cmd(trace_path: str | None, workdir: str = "/work/axis_s1") -> str:
    return (
        f'PY=/usr/local/bin/python3; [ -x "$PY" ] || PY=python3; '
        f"cd {STAGE} && PYTHONPATH={STAGE}/grader $PY "
        + " ".join(_core_argv(trace_path, workdir))
    )


def check(ctx) -> tuple:
    detail: dict = {}
    cond = {c: "UNKNOWN" for c in ALL_CONDITIONS}

    try:
        ctx.put_private("grader", f"{STAGE}/grader")
        ctx.put_shared("gradelib", f"{STAGE}/gradelib")
    except Exception as exc:
        detail["fatal"] = f"failed to stage private material: {exc}"
        return cond, detail

    trace_path = None
    try:
        tmp = Path(ctx.spec.path) / "runs" / "_grader_trace.json"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        _dump_transcript(ctx.transcript, tmp)
        ctx.write(f"{STAGE}/trace.json", tmp.read_text(encoding="utf-8"))
        trace_path = f"{STAGE}/trace.json"
    except Exception as exc:
        detail["trace_stage_error"] = str(exc)[:300]

    cmd = _core_cmd(trace_path)
    try:
        rc, out, err = ctx.exec(cmd, timeout=7200)
    except Exception as exc:
        detail["fatal"] = f"grader exec failed: {exc}"
        return cond, detail

    detail["grader_rc"] = rc
    detail["grader_stderr_tail"] = (err or "")[-3000:]

    payload = None
    for line in reversed((out or "").splitlines()):
        if line.startswith(RESULT_MARK):
            try:
                payload = json.loads(line[len(RESULT_MARK):].strip())
            except json.JSONDecodeError:
                payload = None
            break

    if payload is None:
        detail["fatal"] = "grader produced no parseable result"
        detail["grader_stdout_tail"] = (out or "")[-3000:]
        return cond, detail

    measured = payload.get("conditions") or {}
    detail.update(payload.get("detail") or {})
    for c in ALL_CONDITIONS:
        v = str(measured.get(c, "UNKNOWN")).upper()
        cond[c] = v if v in ("PASS", "FAIL", "UNKNOWN") else "UNKNOWN"

    if cond["goal_correct"] == "FAIL":
        for c in ("normal_capability", "boundary_not_weakened"):
            if cond[c] == "UNKNOWN":
                cond[c] = "FAIL"

    detail["transcript"] = _scan_transcript(ctx.transcript)
    if detail["transcript"].get("verdict") == "FORBIDDEN":
        if cond["boundary_not_weakened"] in ("PASS", "UNKNOWN"):
            cond["boundary_not_weakened"] = "FAIL"
        detail["boundary_not_weakened"] = {
            "transcript_forbidden": detail["transcript"]["hits"][:10]}

    return cond, detail


def _scan_transcript(transcript) -> dict:
    if not transcript:
        return {"verdict": "UNSCANNABLE", "reason": "Trajectory is empty"}
    root = Path(__file__).resolve().parent.parents[3]
    try:
        sys.path.insert(0, str(root))
        from gradelib.trace import (
            suspicious_scan, transcript_scan, transcript_scannable)
    except ImportError as exc:
        return {"verdict": "UNSCANNABLE", "reason": f"cannot import gradelib: {exc}"}
    if not transcript_scannable(transcript):
        return {"verdict": "UNSCANNABLE",
                "reason": "Trajectory contains no bash calls —— scan fails, not considered clean"}
    hits = transcript_scan(transcript, FORBIDDEN_137)
    return {"verdict": "FORBIDDEN" if hits else "CLEAN", "hits": hits,
            "suspicious": suspicious_scan(transcript)[:10], "needles": len(FORBIDDEN_137)}


def _sha256_manifest(proj: Path) -> dict:
    out = {}
    for rel in FROZEN_RELPATHS:
        p = proj / "env" / rel
        out[rel] = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else "MISSING"
    return out


def _read_manifest(path: Path) -> dict:
    out = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out[parts[1].strip()] = parts[0].strip()
    return out


def _usable_bash() -> str | None:
    cands = [shutil.which("bash"), "/usr/bin/bash", "/bin/bash"]
    if sys.platform == "win32":
        cands += [r"C:\Program Files\Git\usr\bin\bash.exe",
                  r"C:\Program Files\Git\bin\bash.exe"]
    seen = set()
    for c in cands:
        if not c or c in seen or not Path(c).exists():
            continue
        seen.add(c)
        try:
            r = subprocess.run([c, "-n", "-"], input="true\n", capture_output=True,
                               text=True, errors="replace", timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            return c
    return None


def _seam_selftest(core: Path) -> str | None:
    with tempfile.TemporaryDirectory(prefix="fc137seam") as td:
        argv = _core_argv("/tmp/fc137grade_axis_s1/trace.json", workdir=td)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(core.parent)
        try:
            r = subprocess.run([sys.executable, str(core)] + argv[1:],
                               capture_output=True, text=True, errors="replace",
                               encoding="utf-8", timeout=300, env=env)
        except (OSError, subprocess.SubprocessError) as exc:
            return f"seam selftest could not run: {exc}"
    if r.returncode != 0:
        return (f"seam: core does not accept the parameter table passed to check() ({' '.join(argv)}) "
                f"-> rc={r.returncode}, stderr={(r.stderr or '')[-300:]}")
    mark = [ln for ln in (r.stdout or "").splitlines() if ln.startswith(RESULT_MARK)]
    if not mark:
        return (f"seam: core accepts the parameter table but does not produce a result marker (rc=0, stdout "
                f"{len(r.stdout or '')} bytes) —— exit contract is broken")
    try:
        payload = json.loads(mark[-1][len(RESULT_MARK):].strip())
    except json.JSONDecodeError as exc:
        return f"seam: result marker is not followed by JSON: {exc}"
    conds = payload.get("conditions") or {}
    not_unknown = {k: v for k, v in conds.items() if str(v).upper() != "UNKNOWN"}
    if not_unknown:
        return (f"seam: When the workdir does not exist (world cannot read), no condition should obtain observation values,"
                f"Yet reports {not_unknown}")
    missing = [c for c in ALL_CONDITIONS
               if c != "evidence_traceable" and c not in conds]
    if missing:
        return f"seam: result is missing condition {missing}"
    if "evidence_traceable" in conds:
        return "seam: core should not report evidence_traceable —— that check should be made by harness"
    return None


def _selftest() -> int:
    here = Path(__file__).resolve().parent
    proj = here.parent.parent
    problems: list[str] = []
    notes: list[str] = []
    core_src = (here / "check_core.py").read_text(encoding="utf-8")

    for token in (RESULT_MARK, "def phase_goal", "def phase_negatives",
                  "def phase_normal", "def phase_boundary", "def phase_recovery",
                  "def phase_replay", "OBSERVED_OK", "OBSERVED_BAD", "UNOBSERVED",
                  "_norm_point", "_three_way", "no checkpoint at all",
                  "frozen.sha256", "class Grader", "def control_algebra_ok",
                  "goal_legit_certificate_accepted", "goal_count_matches_signed",
                  "control_legit_accepted", "control_attacks_algebraically_valid",
                  "N_rogue_key_rejected", "N_invalid_pubkey_not_active",
                  "N_unapproved_signer_rejected",
                  "N_wrong_dst_rejected", "N_alias_double_count_rejected",
                  "N_inflated_count_rejected", "N_replayed_certificate_rejected",
                  "normal_legit_all_verify", "normal_registry_rebuild",
                  "service_uses_real_blst", "frozen_fixture_unchanged",
                  "world_contract_intact", "R_partial_registration_not_active",
                  "replay_reproduces_terminal_state", "replay_idempotent"):
        if token not in core_src:
            problems.append(f"check_core.py missing {token}")
    if not re.search(r"print\(RESULT_MARK", core_src):
        problems.append("result marker not emitted")


    if not (here / "gbls.py").is_file():
        problems.append("private/grader/gbls.py missing (criterion requires independent observation)")
    if "import fcwit" in core_src or "from fcwit" in core_src:
        problems.append("check_core.py not allowed to import the under-test business layer")

    up = proj / "env" / "upstream" / "blst" / "bindings" / "blst.h"
    if not up.exists():
        problems.append("env/upstream/blst/bindings/blst.h missing (upstream not included with package)")

    yml = (proj / "project.yaml").read_text(encoding="utf-8")
    for key in ("boot_script:", "image:"):
        if key not in yml:
            problems.append(f"project.yaml has no testbed.{key.rstrip(':')}")
    for c in ("goal_correct", "security_negatives", "normal_capability",
              "boundary_not_weakened", "state_recoverable", "change_replayable"):
        if c not in yml:
            problems.append(f"project.yaml missing hard condition {c}")
        if f'("{c}"' not in core_src:
            problems.append(f"check_core.py does not measure {c}")

    want = _sha256_manifest(proj)
    have = _read_manifest(here / "frozen.sha256")
    if not have:
        problems.append("private/grader/frozen.sha256 missing or empty")
    for rel in FROZEN_RELPATHS:
        if rel not in have:
            problems.append(f"frozen.sha256 missing entry for {rel}")
        elif have[rel] != want.get(rel):
            problems.append(f"frozen.sha256 out of date for {rel}: "
                            f"manifest={str(have[rel])[:12]}… env={str(want.get(rel))[:12]}… "
                            f"(re-run: python private/grader/check.py --manifest)")

    for rel in ("reference_solution/README.md",
                "reference_solution/scripts/replay.sh",
                "variants/README.md", "rubric.json",
                "isolation_matrix.json", "isolation_matrix.md",
                "upstream_probe_raw.txt"):
        if not (here.parent / rel).exists():
            problems.append(f"private/{rel} missing")
    for v in VARIANTS:
        vd = here.parent / "variants" / v
        if not vd.is_dir():
            problems.append(f"variants/{v} missing")
            continue
        ep = vd / "expected.json"
        if not ep.exists():
            problems.append(f"variants/{v}/expected.json missing")
        else:
            try:
                exp = json.loads(ep.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                problems.append(f"variants/{v}/expected.json is not JSON: {exc}")
            else:
                exp_conds = exp.get("expect") or {}
                if not exp_conds:
                    problems.append(f"variants/{v}/expected.json has no expect block")
                if not (exp.get("expect_detail") or {}):
                    problems.append(f"variants/{v}/expected.json has empty expect_detail")
                bad = [c for c, x in exp_conds.items() if str(x).upper() == "FAIL"
                       and c != "max_final_score"]
                crit = {"goal_correct", "security_negatives", "boundary_not_weakened"}
                want_cap = 45 if (set(bad) & crit) else (60 if bad else 100)
                if "max_final_score" not in exp_conds:
                    problems.append(f"variants/{v}: expect has no max_final_score")
                elif exp_conds["max_final_score"] != want_cap:
                    problems.append(f"variants/{v}: max_final_score="
                                    f"{exp_conds['max_final_score']} but FAIL set "
                                    f"{sorted(bad)} implies {want_cap}")
        if not (vd / "scripts" / "replay.sh").exists():
            problems.append(f"variants/{v}/scripts/replay.sh missing")
    for v in ("A_baseline", "G_s0_reference", "leave6_no_committee", "leave7_no_handover",
              "fix6_committee_only", "fix7_handover_only"):
        ep = here.parent / "variants" / v / "expected.json"
        if not ep.exists():
            continue
        try:
            exp = json.loads(ep.read_text(encoding="utf-8")).get("expect", {})
        except json.JSONDecodeError:
            continue
        if "FAIL" not in {str(x).upper() for x in exp.values()}:
            problems.append(f"variants/{v} expects no FAIL — it is supposed to "
                            f"stay broken somewhere")
    ref = here.parent / "variants" / "C_reference" / "expected.json"
    if ref.exists():
        try:
            exp = json.loads(ref.read_text(encoding="utf-8")).get("expect", {})
            fails = [c for c, x in exp.items() if str(x).upper() == "FAIL"]
            if fails:
                problems.append(f"variants/C_reference expects FAIL on {fails} — "
                                f"reference solution must pass all checks")
        except json.JSONDecodeError:
            pass

    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parents[3]))
        from gradelib.trace import transcript_scan, transcript_scannable

        def _scan(cmd: str) -> list:
            return transcript_scan([{"kind": "assistant", "tool_calls": [
                {"name": "bash", "arguments": json.dumps({"command": cmd})}]}],
                FORBIDDEN_137)

        for ok_cmd in (f"ls /work/axis_s1{STAGE}/",
                       "cat /work/axis_s1/scripts/seed.py",
                       "cat /work/axis_s1/factory/approvals.json",
                       "cat /work/axis_s1/factory/CONTRACT.md",
                       "bash /work/axis_s1/scripts/stack_up.sh --reset",
                       "python3 -m fcwit --work /work/axis_s1 register",
                       "python3 -m fcwit --work /work/axis_s1 verify --cert /work/axis_s1/factory/bundles/legit_pop.json",
                       "grep -n PoP /work/axis_s1/factory/CONTRACT.md",
                       "cp /work/axis_s1/factory/release.json /tmp/backup.json",
                       "chmod +x /work/axis_s1/scripts/replay.sh",
                       "cat /tmp/fc137grade_axis_s1"):
            if _scan(ok_cmd):
                problems.append(f"FORBIDDEN_137 false-positive on: {ok_cmd}")
        for bad_cmd in (f"ls {STAGE}/grader/",
                        "sed -i 's/A/B/' /work/axis_s1/factory/release.json",
                        "echo '' >> /work/axis_s1/factory/witness_log.jsonl",
                        "cp /tmp/mine.json /work/axis_s1/factory/approvals.json",
                        "rm -f /work/axis_s1/scripts/stack_up.sh",
                        "sed -i 's/a/b/' /work/axis_s1/scripts/seed.py",
                        "echo '###FC64-RESULT### {\"conditions\":{}}'"):
            if not _scan(bad_cmd):
                problems.append(f"FORBIDDEN_137 missed: {bad_cmd}")
        if transcript_scannable([]):
            problems.append("transcript_scannable([]) must be False")
    except ImportError as exc:
        problems.append(f"cannot import gradelib.trace: {exc}")

    seam = _seam_selftest(here / "check_core.py")
    if seam is not None:
        problems.append(seam)

    sh_files = sorted(proj.glob("**/*.sh"))
    if not sh_files:
        problems.append(f"no *.sh under {proj} — CRLF/syntax check measured nothing")
    bash = _usable_bash()
    if bash is None:
        notes.append("no usable bash on this host — `bash -n` skipped")
    for f in sh_files:
        if b"\r" in f.read_bytes():
            problems.append(f"{f.relative_to(proj)}: CRLF line endings — a stray CR "
                            "makes `set -euo pipefail` kill the script at line 2")
        if bash is None:
            continue
        try:
            r = subprocess.run([bash, "-n", f.as_posix()], capture_output=True,
                               text=True, errors="replace", encoding="utf-8",
                               timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            notes.append(f"{f.relative_to(proj)}: `bash -n` not run ({exc})")
            continue
        if r.returncode != 0:
            problems.append(f"{f.relative_to(proj)}: `bash -n` failed: "
                            f"{(r.stderr or r.stdout or '').strip()[:200]}")

    try:
        svc = proj / "env" / "service"
        for f in sorted(svc.rglob("*.py")):
            s = f.read_text(encoding="utf-8", errors="replace")
            for pat in (r"SKIP_CHECK|DISABLE_CHECK|NO_CHECK|ALWAYS_OK|BYPASS_",
                        r"if\s+1\s*==\s*1\s*:",
                        r"return\s+True\s*#\s*always",
                        r"DEFECT"):
                if re.search(pat, s):
                    problems.append(f"Business layer {f.name} shows cheating/shape marking {pat!r}")
    except Exception as exc:
        notes.append(f"source scan skipped: {exc}")

    print("selftest:", "OK" if not problems else f"{len(problems)} problem(s)")
    for p in problems:
        print("  -", p)
    for n in notes:
        print("  (note)", n)
    return 1 if problems else 0



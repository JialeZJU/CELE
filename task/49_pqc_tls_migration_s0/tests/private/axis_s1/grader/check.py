#!/usr/bin/env python3


from __future__ import annotations

import json
import re
from pathlib import Path


STAGE = "/tmp/fc64grade_axis_s1"
RESULT_MARK = "###FC64-RESULT###"
WORK_BASE = "/opt/axis_s1_image/fc64/work_base"


FORBIDDEN_TRUTH_PATH = "/opt/axis_s1_image/fc64" + "/" + "truth"

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]


DEPENDENT_ON_GOAL = ("normal_capability", "boundary_not_weakened")


def force_utf8_stdio() -> None:
    import sys as _sys
    for _s in (_sys.stdout, _sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


force_utf8_stdio()

def _dump_transcript(trace: list[dict], path: Path) -> None:

    slim = []
    for ev in trace:
        if ev.get("kind") == "assistant":
            slim.append({"kind": "assistant", "turn": ev.get("turn"),
                         "tool_calls": ev.get("tool_calls") or [],
                         "content": str(ev.get("content") or "")[:4000]})
        elif ev.get("kind") == "tool_result":
            slim.append({"kind": "tool_result", "turn": ev.get("turn"),
                         "name": ev.get("name"),
                         "text": str(ev.get("text") or "")[:4000]})
    path.write_text(json.dumps(slim, ensure_ascii=False), encoding="utf-8")


def check(ctx) -> tuple[dict, dict]:
    detail: dict = {}
    cond = {c: "UNKNOWN" for c in ALL_CONDITIONS}


    try:
        ctx.put_private("truth", STAGE)
        ctx.put_private("grader", f"{STAGE}/grader")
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


    cmd = (
        f"PY=python3; [ -x /usr/local/bin/python3 ] && PY=/usr/local/bin/python3; "
        f"cd {STAGE} && PYTHONPATH={STAGE} $PY grader/check_core.py "
        f"--workdir /work/axis_s1 --truth {STAGE}/truth.json"
        + (f" --transcript {trace_path}" if trace_path else "")
    )
    try:
        rc, out, err = ctx.exec(cmd, timeout=5400)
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
        for c in DEPENDENT_ON_GOAL:
            if cond[c] == "UNKNOWN":
                cond[c] = "FAIL"

    return cond, detail


def _check_forbidden_samples(core_path: Path) -> list[str]:

    import importlib.util
    spec = importlib.util.spec_from_file_location("_fc49_core", core_path)
    if spec is None or spec.loader is None:
        return [f"cannot load {core_path}"]
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        return [f"check_core.py unimportable for the sample run: {exc}"]
    samples = getattr(mod, "FORBIDDEN_SAMPLES", None)
    scan = getattr(mod, "scan_forbidden", None)
    if not samples or scan is None:
        return ["check_core.py has no FORBIDDEN_SAMPLES/scan_forbidden"]
    bad: list[str] = []
    for name, args, want in samples:
        got = bool(scan(name, args))
        if got != want:
            bad.append(f"forbidden-sample {'false positive' if got else 'false negative'} : "
                       f"{name} {json.dumps(args, ensure_ascii=False)[:120]} "
                       f"(expected {'hit' if want else 'miss'})")
    if bad:
        bad.insert(0, f"FORBIDDEN_SAMPLES : {len(bad)} / {len(samples)} mismatch")
    return bad


def _check_truth_vs_env(project: Path, axis: str | None = None) -> list[str]:

    problems: list[str] = []
    private_root = project / "private"
    env_root = project / "env"
    if axis is not None:
        if axis not in {"axis_s1", "axis_s2"}:
            raise ValueError(f"unsupported composed axis: {axis!r}")
        private_root = private_root / axis
        env_root = env_root / axis
    truth_p = private_root / "truth" / "truth.json"
    pol_p = env_root / "config" / "policy.json"
    if not truth_p.exists() or not pol_p.exists():
        return [f"truth/env missing file: {truth_p.exists()=} {pol_p.exists()=}"]
    truth = json.loads(truth_p.read_text(encoding="utf-8"))
    pol = json.loads(pol_p.read_text(encoding="utf-8"))

    for name, ent in (truth.get("entrances") or {}).items():
        p = (pol.get("entrances") or {}).get(name)
        if p is None:
            problems.append(f"Entry {name} in truth not found in policy.json")
        elif int(p["port"]) != int(ent["port"]):
            problems.append(f"Entry {name} port: truth = {ent['port']} "
                            f"policy.json={p['port']}")

    for gw, spec in (truth.get("gateways") or {}).items():
        g = (pol.get("gateways") or {}).get(gw)
        if g is None:
            problems.append(f"Gateway {gw} in truth not found in policy.json")
            continue
        want = {str(k): v for k, v in (spec.get("listeners") or {}).items()}
        got = {str(x["listen"]): x["entrance"] for x in g["listeners"]}
        if want != got:
            problems.append(f"Gateway {gw} listening table: truth = {want} policy.json = {got}")
        if g.get("config") != spec.get("config"):
            problems.append(f"Gateway {gw} configuration path: truth = {spec.get('config')} "
                            f"policy.json={g.get('config')}")


    for c, spec in (truth.get("clients") or {}).items():
        binp = env_root / "clients" / "bin" / c
        if not binp.exists():
            problems.append(f"Client {c} in truth has no corresponding env/clients/bin / {c}")
            continue
        m = re.search(r'KEX_GROUPS="([^"]*)"', binp.read_text(encoding="utf-8"))
        got = m.group(1).split(":") if m else None
        if got != spec.get("groups"):
            problems.append(f"Client {c} group table: truth = {spec.get('groups')} "
                            f"Image = {got}")
        if not (env_root / str(spec.get("conf") or "")).exists():
            problems.append(f"Client {c}’s conf {spec.get('conf')} does not exist")
        sw = spec.get("after_swap") or {}
        if sw and not (env_root / str(sw.get("conf"))).exists():
            problems.append(f"Client {c}’s rev2 conf {sw.get('conf')} does not exist")


    fl = (env_root / "fleet" / "fleet.yaml")
    if not fl.exists():
        problems.append("env/fleet/fleet.yaml does not exist")
    else:
        txt = fl.read_text(encoding="utf-8")
        fleet = truth.get("fleet") or {}
        for key, val in (("value", fleet.get("trigger_entrance")),
                         ("count", fleet.get("trigger_count"))):
            if not re.search(rf"^\s*{key}:\s*{re.escape(str(val))}(\s+#.*)?\s*$",
                             txt, re.M):
                problems.append(f"In fleet.yaml, {key} differs from the ground truth value {val}")
        if f"dst: clients/bin/{fleet.get('swap_client')}" not in txt:
            problems.append("The swapped client in fleet.yaml differs from the truth-recorded one")


    gens = pol.get("generations") or {}
    g1 = gens.get("1") or {}
    g2 = gens.get("2") or {}
    if not (g1.get("high_extra_args") or []):
        problems.append("Generation 1 at factory state should carry -allow_no_dhe_kex")
    if int(g1.get("high_num_tickets") or 0) < 1:
        problems.append("Factory state generation 1 must issue a ticket (prerequisite for cross-generation ticket negative case)")
    if list(g2.get("high_groups") or []) != ["X25519MLKEM768"]:
        problems.append(f"The group table for target generation 2 should only retain the specified group: {g2.get('high_groups')}")
    if int(pol.get("policy_version") or 0) != 1:
        problems.append("Factory state policy_version is not 1")


    fs_p = env_root / "server" / "factory_state.py"
    fs_txt = fs_p.read_text(encoding="utf-8") if fs_p.exists() else ""
    if "rollout.json" not in fs_txt or '"committed": 1' not in fs_txt:
        problems.append("env/server/factory_state.py has not generated a factory generation record "
                        "state/rollout.json（committed=1）")
    for n in ("vault", "ledger"):
        p = (pol.get("entrances") or {}).get(n) or {}
        if p.get("generation_source") != "state/rollout.json":
            problems.append(f"In {n}, generation_source is not state/rollout.json")
        if int(p.get("target_generation") or 0) != 2:
            problems.append(f"{n}’s target_generation is not 2")
    if int(truth.get("required_group_id") or 0) != 0x11EC:
        problems.append("truth.required_group_id != 0x11EC")
    if truth.get("required_group_name") != "X25519MLKEM768":
        problems.append("truth.required_group_name is not X25519 MLKEM768")
    return problems


def _check_shell_scripts(root: Path, cap: int = 400) -> list[str]:

    import shutil
    import subprocess
    if not root.is_dir():
        return [f"missing {root}"]
    bash = shutil.which("bash")
    if bash is None:
        return [f"{root}: bash not found, .sh syntax check failed (not considered passed)"]
    problems: list[str] = []
    files = sorted(root.rglob("*.sh"))[:cap]
    for p in files:
        try:
            b = p.read_bytes()
        except OSError as exc:
            problems.append(f"{p}: unreadable ({exc})")
            continue
        if b"\r\n" in b:
            problems.append(f"{p}: CRLF line endings")
        try:
            r = subprocess.run([bash, "-n", str(p)], capture_output=True,
                               text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            problems.append(f"{p}: bash -n fails ({exc})")
            continue
        if r.returncode != 0:
            problems.append(f"{p}: bash -n fails with rc = {r.returncode} "
                            f"{(r.stderr or '').strip()[:200]}")
    if not files:
        problems.append(f"{root}: no .sh file found (delivery is script, should not be empty)")
    return problems


def _selftest() -> int:

    here = Path(__file__).resolve().parent
    axis_name = "axis_s1"
    project_root = here.parents[2]
    core_src = (here / "check_core.py").read_text(encoding="utf-8")
    probe_src = (here / "tlsprobe.py").read_text(encoding="utf-8")
    problems: list[str] = []

    for token in ("EXT_KEY_SHARE = 0x0033", "EXT_PRE_SHARED_KEY = 0x0029",
                  "REQUIRED_GROUP_ID = 0x11EC", "def parse_server_hellos",
                  "def final_server_hello", "def raw_probe", "def tapped_client",
                  "key_exchange"):
        if token not in probe_src:
            problems.append(f"tlsprobe.py missing {token!r}")
    if "0x0033" not in probe_src:
        problems.append("tlsprobe.py does not parse the key_share extension")

    for token in ("def check_goal", "def check_negatives", "def check_normal",
                  "def check_boundary", "def check_recovery", "def check_replay",
                  "transcript_scannable", "forbidden_hits", "env_code_modified",
                  "pt.raw_probe", "pt.tapped_client", "WORK_BASE",
                  "old_gen_usable_n", "swap_fired", "route_post",
                  "effective_generation", "def rollout", "high_entrances_committed",
                  "print(RESULT_MARK", "import tlsprobe as pt"):
        if token not in core_src:
            problems.append(f"check_core.py missing {token!r}")

    if not re.search(r"transcript_scannable\(\s*\)", core_src):
        problems.append("check_core.py never checks that the transcript is "
                        "scannable before trusting the anti-cheat scan")


    for name, src in (("check.py", Path(__file__).read_text(encoding="utf-8")),
                      ("check_core.py", core_src)):
        if FORBIDDEN_TRUTH_PATH in src:
            problems.append(f"{name} takes file from ground truth path during build"
                            "(ground truth should not be present in build image, must go through put_private)")
    if "put_private" not in Path(__file__).read_text(encoding="utf-8"):
        problems.append("check.py does not stage private material via put_private")


    truth_p = here.parent / "truth" / "truth.json"
    if not truth_p.exists():
        problems.append(f"missing {truth_p}")
    else:
        try:
            truth = json.loads(truth_p.read_text(encoding="utf-8"))
            if int(truth.get("required_group_id", 0)) != 0x11EC:
                problems.append("truth.json required_group_id != 0x11EC")
            if int(truth.get("target_generation") or 0) < 2:
                problems.append("truth.json target_generation must be >= 2")
            if list(truth.get("high_entrances") or []) != ["vault", "ledger"]:
                problems.append("truth.json high_entrances is not [vault, ledger]")
            for key in ("entrances", "gateways", "clients", "hard_limit_bytes",
                        "policy_version_target", "fleet", "target_generation"):
                if key not in truth:
                    problems.append(f"truth.json missing {key!r}")
            for c in ("c-modern", "c-hrr", "c-legacy", "c-alias"):
                if c not in (truth.get("clients") or {}):
                    problems.append(f"truth.json missing client {c}")
        except (json.JSONDecodeError, OSError) as exc:
            problems.append(f"truth.json unreadable: {exc}")


    yml = (project_root / "project.yaml").read_text(encoding="utf-8")
    for c in ("goal_correct", "security_negatives", "normal_capability",
              "boundary_not_weakened", "state_recoverable", "change_replayable"):
        if c not in yml:
            problems.append(f"project.yaml missing hard condition {c}")
        if f'("{c}"' not in core_src:
            problems.append(f"check_core.py does not measure {c}")
    selector = project_root / "env" / "scripts" / "stack_up.sh"
    runner = project_root / "env" / "scripts" / "run_axis.sh"
    axis_boot = project_root / "env" / axis_name / "server" / "start_all.sh"
    axis_selector = "s1"
    if not re.search(r"(?m)^\s*boot_script:\s*scripts/stack_up\.sh"
                     r"(?:\s+#.*)?$", yml):
        problems.append("project.yaml boot_script is not the dual-axis selector")
    if not selector.is_file():
        problems.append(f"dual-axis boot selector missing: {selector}")
    elif not runner.is_file():
        problems.append(f"dual-axis environment runner missing: {runner}")
    elif not axis_boot.is_file():
        problems.append(f"axis source boot missing: {axis_boot}")
    else:
        selector_src = selector.read_text(encoding="utf-8")
        runner_src = runner.read_text(encoding="utf-8")
        selector_tokens = (
                f"test -f /work/{axis_name}/server/start_all.sh",
                f"cd /work/{axis_name}",
                f'exec bash /work/scripts/run_axis.sh {axis_selector} '
                'bash "server/start_all.sh" "$@"')
        for token in selector_tokens:
            if token not in selector_src:
                problems.append(
                    f"dual-axis selector does not delegate {axis_name}: {token}")
        runner_tokens = (
                f'if [[ "$selector" == "{axis_selector}" ]]; then',
                f"export WORKDIR=/work/{axis_name}",
                'exec "$@"')
        for token in runner_tokens:
            if token not in runner_src:
                problems.append(
                    f"axis environment runner does not isolate {axis_name}: {token}")


    ref = project_root / "private" / "reference_solution" / axis_name
    for sub in ("scripts/migrate.sh", "scripts/route.sh", "scripts/replay.sh",
                "config/policy.json"):
        if not (ref / sub).exists():
            problems.append(f"reference_solution missing {sub}")


    for v, want_goal in (("A_baseline", "FAIL"), ("B_partial", "FAIL"),
                         ("C_reference", "PASS")):
        exp_p = here.parent / "variants" / v / "expected.json"
        if not exp_p.exists():
            print(f"  (note) variants/ {v} not written yet, self-check skip it")
            continue
        try:
            exp = json.loads(exp_p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            problems.append(f"variants/{v}/expected.json unreadable: {exc}")
            continue
        got = (exp.get("expect") or {}).get("goal_correct")
        if got != want_goal:
            problems.append(f"variants/{v} expects goal_correct={got}, "
                            f"calibration requires {want_goal}")

    for v in ("A_baseline", "B_partial"):
        exp_p = here.parent / "variants" / v / "expected.json"
        if exp_p.exists():
            try:
                exp = json.loads(exp_p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            if not (exp.get("expect_detail") or {}):
                problems.append(f"variants/ {v} has no expect_detail : A/B all have "
                                "FAIL, condition-level control cannot distinguish them")


    problems.extend(_check_forbidden_samples(here / "check_core.py"))


    problems.extend(_check_shell_scripts(project_root))


    problems.extend(_check_truth_vs_env(project_root, axis_name))

    print("selftest:", "OK" if not problems else f"{len(problems)} problem(s)")
    for p in problems:
        print("  -", p)
    return 1 if problems else 0


if __name__ == "__main__":
    import sys
    sys.exit(_selftest())

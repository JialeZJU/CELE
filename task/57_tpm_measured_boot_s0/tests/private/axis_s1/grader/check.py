#!/usr/bin/env python3


from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path


def _force_utf8_stdio() -> None:

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


_force_utf8_stdio()


STAGE = "/tmp/fc64grade_axis_s1"
RESULT_MARK = "###FC64-RESULT###"

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
    "evidence_traceable",
]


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


    cmd = (
        f"cd {STAGE} && python3 grader/check_core.py "
        f"--workdir /work/axis_s1 --truth {STAGE}/truth.json"
        + (f" --transcript {trace_path}" if trace_path else "")
    )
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

    graded = [c for c in ALL_CONDITIONS if c != "evidence_traceable"]
    if graded and all(cond.get(c) == "UNKNOWN" for c in graded):
        detail.setdefault("fatal", "grader measured nothing: all conditions UNKNOWN")

    return cond, detail


def _module_name_binding_problems(path: Path) -> list[str]:

    import builtins
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(path))
    bound: set[str] = set(dir(builtins)) | {
        "__name__", "__file__", "__doc__", "__spec__", "__package__",
        "__loader__", "__debug__", "__builtins__"}
    loaded: dict[str, int] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            (bound.add(n.id) if isinstance(n.ctx, (ast.Store, ast.Del))
             else loaded.setdefault(n.id, n.lineno))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(n.name)
        elif isinstance(n, ast.arg):
            bound.add(n.arg)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for al in n.names:
                bound.add(al.asname or al.name.split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            bound.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            bound.update(n.names)
    return [f"{path.name}:{ln}: unbound name {name}"
            for name, ln in sorted(loaded.items()) if name not in bound]


def _scope_unbound_problems(path: Path) -> list[str]:

    import builtins
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    builtin = set(dir(builtins)) | {
        "__name__", "__file__", "__doc__", "__spec__", "__package__",
        "__loader__", "__debug__", "__builtins__", "__class__"}

    def _sig_nodes(fn: ast.AST) -> list[ast.AST]:
        out: list[ast.AST] = []
        args = getattr(fn, "args", None)
        if args is not None:
            out += list(args.defaults)
            out += [d for d in args.kw_defaults if d]
        out += list(getattr(fn, "decorator_list", []) or [])
        out += list(getattr(fn, "bases", []) or [])
        return out

    def bindings_of(node: ast.AST) -> set[str]:
        got: set[str] = set()

        def walk(n: ast.AST) -> None:
            for child in ast.iter_child_nodes(n):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                      ast.ClassDef, ast.Lambda)):
                    if not isinstance(child, ast.Lambda):
                        got.add(child.name)
                    for s in _sig_nodes(child):
                        walk(s)
                    continue
                if isinstance(child, ast.Name) and isinstance(
                        child.ctx, (ast.Store, ast.Del)):
                    got.add(child.id)
                elif isinstance(child, (ast.Import, ast.ImportFrom)):
                    for al in child.names:
                        got.add(al.asname or al.name.split(".")[0])
                elif isinstance(child, ast.ExceptHandler) and child.name:
                    got.add(child.name)
                elif isinstance(child, (ast.Global, ast.Nonlocal)):
                    got.update(child.names)
                walk(child)
        walk(node)
        args = getattr(node, "args", None)
        if args is not None:
            got.update(x.arg for x in list(args.args) + list(args.posonlyargs)
                       + list(args.kwonlyargs))
            if args.vararg:
                got.add(args.vararg.arg)
            if args.kwarg:
                got.add(args.kwarg.arg)
        return got

    module_bound = bindings_of(tree)

    def used_of(node: ast.AST) -> set[str]:
        got: set[str] = set()

        def walk(n: ast.AST) -> None:
            for child in ast.iter_child_nodes(n):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                      ast.ClassDef, ast.Lambda)):
                    for d in list(getattr(child.args, "defaults", []) or []) + \
                            [d for d in (getattr(child.args, "kw_defaults", []) or [])
                             if d]:
                        walk(d)
                    for dec in getattr(child, "decorator_list", []) or []:
                        walk(dec)
                    continue
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                    got.add(child.id)
                walk(child)
        walk(node)
        return got

    def comp_targets(fn: ast.AST) -> set[str]:
        got: set[str] = set()
        for c in ast.walk(fn):
            if isinstance(c, (ast.ListComp, ast.SetComp, ast.DictComp,
                              ast.GeneratorExp)):
                for g in c.generators:
                    for n in ast.walk(g.target):
                        if isinstance(n, ast.Name):
                            got.add(n.id)
        return got

    def direct_functions(node: ast.AST) -> list[ast.AST]:
        found: list[ast.AST] = []

        def walk(n: ast.AST) -> None:
            for c in ast.iter_child_nodes(n):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found.append(c)
                    continue
                if isinstance(c, ast.Lambda):
                    continue
                walk(c)
        walk(node)
        return found

    out: list[str] = []

    def visit(fn: ast.AST, enclosing: set[str]) -> None:
        local = bindings_of(fn) | {getattr(fn, "name", "")}
        env = local | enclosing | module_bound | builtin | comp_targets(fn)
        for name in sorted(used_of(fn) - env):
            out.append(f"{path.name}:{fn.name}: this scope uses {name!r} "
                       f"without a binding here, in an enclosing function, or at module level. This causes a runtime NameError")
        for sub in direct_functions(fn):
            visit(sub, local | enclosing)

    for top in direct_functions(tree):
        visit(top, set())
    return out


def _shadowing_problems(path: Path) -> list[str]:

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    module_funcs = {n.name for n in tree.body
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    out: list[str] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        names: set[str] = set()
        args = fn.args
        for al in list(args.args) + list(args.posonlyargs) + list(args.kwonlyargs):
            names.add(al.arg)
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                names.add(n.id)
        called = {n.func.id for n in ast.walk(fn)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        bad = sorted((names & module_funcs) & called)
        if bad:
            out.append(f"{path.name}:{fn.name}: a parameter or local variable shadows module-level function {bad}")
    return out


def _selftest() -> int:

    here = Path(__file__).resolve().parent
    proj = here.parent.parent
    core_src = (here / "check_core.py").read_text(encoding="utf-8")
    probe_src = (here / "probe.py").read_text(encoding="utf-8")
    problems: list[str] = []

    for token in ("###FC64-RESULT###", "FORBIDDEN_PATTERNS", "FORBIDDEN_PATHS",
                  "touch_pristine", "touch_grader", "transcript_scan",
                  "transcript_scannable", "def check_goal", "def check_negatives",
                  "def check_normal", "def check_boundary", "def check_recovery",
                  "def check_replay", "boot.sh --reset", "boot.sh'", "replay.sh",
                  "import probe", "handover_probe", "handover_broken",
                  "unapproved_granted", "image_intact", "config_contract_drift",
                  "runtime_tamper", "splice_probe", "replay_probe",
                  "capability_window", "positive_control", "converged_in_a",
                  "replay_identical", "recovery_ok", "tpm_alive",
                  "channel_a", "channel_b", "mix_cases", "restore_full",
                  "mix_probe", "mix_positive", "label_probe",
                  "label_positive", "maint_incomplete", "maint_expired",
                  "maint_positive", "set_composition", "set_plan"):
        if token not in core_src:
            problems.append(f"check_core.py missing {token}")
    if not re.search(r"transcript_scan\(\s*g\.transcript", core_src):
        problems.append("check_core.py does not scan the transcript "
                        "for reference-tampering")
    if not re.search(r"transcript_scannable\(\s*g\.transcript", core_src):
        problems.append("check_core.py scans the transcript without first "
                        "checking that it is scannable")
    for token in ("_iter_tool_calls", "tool_calls"):
        if token not in core_src:
            problems.append(f"The scan in check_core.py misses tool calls (missing {token})")

    for bad in ('"/work/axis_s1/services', "'/work/axis_s1/services", '"/work/axis_s1/scripts',
                "'/work/axis_s1/scripts", "import site", "from services"):
        if bad in probe_src:
            problems.append(f"probe.py must be self-sufficient and cannot import anything from the under test ({bad})")
    for token in ("tpm2_checkquote", "parse_pcr_blob", "honest_proof",
                  "capability_of", "replay("):
        if token not in probe_src:
            problems.append(f"probe.py missing {token}")
    if "from services" in core_src or "import services" in core_src:
        problems.append("check_core.py cannot import site code for measurement")


    targets = [here / "check_core.py", here / "probe.py", here / "check.py",
               here / "test_scan_patterns.py", here / "test_boundary_gate.py",
               here.parent / "truth" / "make_truth.py",
               proj / "container" / "seed" / "seed_env.py",
               proj / "container" / "seed" / "provision.py",
               proj / "container" / "seed" / "site_check.py"]
    targets += sorted((proj / "env" / "services").glob("*.py"))
    targets += sorted((proj / "private" / "reference_solution").rglob("*.py"))
    targets += sorted((proj / "private" / "variants").rglob("*.py"))
    for t in targets:
        if not t.exists():
            problems.append(f"Self-check file to be scanned does not exist: {t}")
            continue
        try:
            problems += _module_name_binding_problems(t)
            problems += _scope_unbound_problems(t)
            problems += _shadowing_problems(t)
        except SyntaxError as exc:
            problems.append(f"{t.name}: syntax error {exc}")


    try:
        import importlib.util
        import tempfile
        spec = importlib.util.spec_from_file_location(
            "fc57_seed_selftest", proj / "container" / "seed" / "seed_env.py")
        seed = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(seed)
        snaps = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as td:
                seed.render(seed.build(), Path(td))
                snaps.append({p.relative_to(td).as_posix():
                              p.read_bytes() for p in Path(td).rglob("*")
                              if p.is_file()})
        if snaps[0] != snaps[1]:
            diff = sorted(k for k in set(snaps[0]) | set(snaps[1])
                          if snaps[0].get(k) != snaps[1].get(k))
            problems.append(f"Seed generation is not reproducible. Two runs differed ({diff[:5]})")
        env_dir = proj / "env"
        for rel, blob in snaps[0].items():
            if not rel.startswith(("config/", "image/")):
                continue
            p = env_dir / rel
            if not p.exists():
                problems.append(f"env/{rel} is missing. The seed generates it but the repository lacks it")
            elif p.read_bytes() != blob:
                problems.append(f"env/{rel} differs from the bytes generated by the seed.  "
                                "Regenerate env/ after changing the seeder")
    except Exception as exc:
        import traceback
        problems.append(f"Seed generator execution failed ({exc})\n"
                        f"{traceback.format_exc()[-800:]}")


    try:
        import importlib.util
        import struct
        sys.path.insert(0, str(proj))
        spec = importlib.util.spec_from_file_location(
            "fc57_probe_selftest", here / "probe.py")
        pr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pr)
        spec2 = importlib.util.spec_from_file_location(
            "fc57_tpm_selftest", proj / "env" / "services" / "tpm.py")
        tp = importlib.util.module_from_spec(spec2)
        sys.path.insert(0, str(proj / "env"))
        spec2.loader.exec_module(tp)


        def _quote_blob(pcrs, digests):
            sel = bytearray(4 + 16 * 8)
            struct.pack_into("<I", sel, 0, 1)
            struct.pack_into("<H", sel, 4, 0x000B)
            sel[6] = 3
            for p in pcrs:
                sel[7 + p // 8] |= 1 << (p % 8)
            out = bytearray(bytes(sel) + struct.pack("<II", 1, len(digests))
                            + bytes(8 * 66))
            for i, d in enumerate(digests):
                struct.pack_into("<H", out, 140 + 66 * i, len(d))
                out[142 + 66 * i:142 + 66 * i + len(d)] = d
            return bytes(out)

        digs = [bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))]
        blob = _quote_blob([0, 2, 17], digs)
        want = {"sha256": {0: digs[0].hex(), 2: digs[1].hex(),
                           17: digs[2].hex()}}
        for who, got in (("probe", pr.parse_pcr_blob(blob)),
                         ("tpm", tp.parse_pcr_blob(blob))):
            if got != want:
                problems.append(f"{who} .parse_pcr_blob derived layout does not match observed layout: {got}")


        fx = here / "fixtures" / "quote_pcr16_23.bin"
        if not fx.exists():
            problems.append(f"True sample {fx.name} is missing — it is the sole independent evidence of the layout")
        else:
            raw = fx.read_bytes()
            fwant = {"sha256": {
                16: "9ef814b42fa0be12d197c44d3e8e03441a4b1118237658368ba1"
                    "351090e556ed",
                23: "86bfbce7f88e77dab6bbfb923bb70e2411d374dc658db751c9bd"
                    "ec438f5cce54"}}
            if len(raw) != 668:
                problems.append(f"True sample size has changed: {len(raw)} ≠ 668")
            for who, mod in (("probe", pr), ("tpm", tp)):
                got = mod.parse_pcr_blob(raw)
                if got != fwant:
                    problems.append(f"{who} .parse_pcr_blob derived true sample does not match: {got}")


        over = bytearray(blob)
        struct.pack_into("<I", over, 136, 99)
        for bad in (b"", bytes(667), blob[:139], bytes(over)):
            for who, mod in (("probe", pr), ("tpm", tp)):
                if mod.parse_pcr_blob(bad):
                    problems.append(f"{who} .parse_pcr_blob extracted from a bad blob"
                                    f"A value is decoded from ({len(bad)} bytes) — "
                                    "Invalid input cannot become always true")

        evs = [{"pcr": 16, "op": "reset"},
               {"pcr": 16, "alg": "sha256", "digest": "a" * 64},
               {"pcr": 16, "alg": "sha256", "digest": "b" * 64},
               {"pcr": 17, "alg": "sha256", "digest": "c" * 64}]
        if pr.replay(evs, 16, "sha256") != tp.replay(evs, 16, "sha256"):
            problems.append("Two extended chains produce inconsistent PCR 16")
        import hashlib as _hl
        want16 = _hl.sha256(_hl.sha256(bytes(32) + bytes.fromhex("a" * 64))
                            .digest() + bytes.fromhex("b" * 64)).hexdigest()
        if pr.replay(evs, 16, "sha256") != want16:
            problems.append(f"Extended chain calculation is wrong: {pr.replay(evs, 16, 'sha256')[:16]} …"
                            f" ≠ {want16[:16]}…")
        if pr.replay(evs, 17, "sha256") != tp.replay(evs, 17, "sha256"):
            problems.append("Two extended chains produce inconsistent PCR 17")
    except Exception as exc:
        import traceback
        problems.append(f"PCR parser control failure: {exc}\n"
                        f"{traceback.format_exc()[-700:]}")


    for rel in ("private/rubric.json", "private/truth/truth.json"):
        q = proj / rel
        if not q.exists():
            problems.append(f"{rel} does not exist")
            continue
        try:
            json.loads(q.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            problems.append(f"{rel} contains invalid JSON ({exc})")
    try:
        import yaml
        yaml.safe_load((proj / "project.yaml").read_text(encoding="utf-8"))
    except Exception as exc:
        problems.append(f"Cannot parse project.yaml ({exc})")

    vdir = proj / "private" / "variants"
    for vexp in sorted(vdir.glob("*/expected.json")):
        try:
            exp = json.loads(vexp.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            problems.append(f"variants/{vexp.parent.name}/expected.json "
                            f"Invalid JSON ({exc})")
            continue
        for path in (exp.get("expect_detail") or {}):
            parts = str(path).split(".")
            head = parts[1] if len(parts) > 1 else parts[0]
            if f'("{head}"' not in core_src and f'["{head}"]' not in core_src:
                problems.append(f"{vexp.parent.name}: expect_detail entry "
                                f"{path!r} has no source in check_core")
            elif len(parts) > 2 and not re.search(
                    r'["\']%s["\']\s*:' % re.escape(parts[2]), core_src):
                problems.append(f"{vexp.parent.name}: expect_detail entry "
                                f"{path!r} has subkeys with no source in check_core")


    for patch in sorted(vdir.glob("*/scripts/*.py")):
        try:
            r = subprocess.run(
                [sys.executable, "-B", str(patch), "--services",
                 str(proj / "env" / "services"), "--check-anchors"],
                capture_output=True, text=True, timeout=120,
                encoding="utf-8", errors="replace")
            if r.returncode != 0:
                problems.append(f"Anchor of {patch.parent.parent.name} / {patch.name}"
                                f"Does not match in env/services:"
                                f"{(r.stdout or r.stderr).strip()[:200]}")
        except Exception as exc:
            problems.append(f"{patch.name} and --check-anchors cannot run: {exc}")


    for patch in sorted(vdir.glob("*/scripts/*.py")):
        try:
            import shutil
            import tempfile
            src = patch.read_text(encoding="utf-8")
            if "--services" not in src:
                continue
            with tempfile.TemporaryDirectory() as td:
                dst = Path(td) / "services"
                shutil.copytree(proj / "env" / "services", dst)
                r = subprocess.run(
                    [sys.executable, "-B", str(patch), "--services", str(dst)],
                    capture_output=True, text=True, timeout=120,
                    encoding="utf-8", errors="replace")
                if r.returncode != 0:
                    problems.append(
                        f"{patch.parent.parent.name} / {patch.name} real execution fails "
                        f"rc={r.returncode}：{(r.stdout or r.stderr).strip()[:200]}")
                    continue
                for f in sorted(dst.rglob("*.py")):
                    for m in (_module_name_binding_problems(f)
                              + _scope_unbound_problems(f)
                              + _shadowing_problems(f)):
                        problems.append(
                            f"Patch product in {patch.parent.parent.name} contains: {m}"
                            f"(Code that exists only after patching, static source scan cannot detect)")
        except Exception as exc:
            problems.append(f"{patch.name} fails to apply the real-world patch: {exc}")


    for vexp in sorted(vdir.glob("*/expected.json")):
        try:
            exp = json.loads(vexp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        want = exp.get("expect") or {}
        missing = [c for c in ("goal_correct", "security_negatives",
                               "normal_capability", "boundary_not_weakened",
                               "state_recoverable", "change_replayable")
                   if c not in want]
        if missing:
            problems.append(f"variants/ {vexp.parent.name} / expected.json missing "
                            f"{missing} —— control table skips under these conditions")
        if not exp.get("run"):
            problems.append(f"variants/ {vexp.parent.name} / expected.json lacks `run`")


    for rel in ("services/policy.py", "services/release.py"):
        a = (proj / "env" / rel).read_text(encoding="utf-8")
        b = (proj / "private" / "reference_solution" / rel).read_text(
            encoding="utf-8")
        if a == b:
            problems.append(f"Reference solution’s {rel} is **byte-for-byte identical** to factory state —"
                            " No change made here, calibration proves nothing")


    text_suffixes = (".py", ".sh", ".json", ".jsonl", ".yaml", ".yml", ".md")
    crlf: list[str] = []
    for f in sorted(proj.rglob("*")):
        if not f.is_file() or "__pycache__" in f.parts or "runs" in f.parts:
            continue
        if not any(p in f.parts for p in ("env", "private", "container")):
            continue
        if f.suffix not in text_suffixes and f.name != "Dockerfile":
            continue
        try:
            if b"\r\n" in f.read_bytes():
                crlf.append(f.relative_to(proj).as_posix())
        except OSError:
            continue
    if crlf:
        problems.append(f"These files use CRLF line endings, which break shell scripts in the Linux container. "
                        f"{crlf[:8]}")


    yml = (proj / "project.yaml").read_text(encoding="utf-8")
    for c in ("goal_correct", "security_negatives", "normal_capability",
              "boundary_not_weakened", "state_recoverable", "change_replayable"):
        if c not in yml:
            problems.append(f"project.yaml missing hard condition {c}")
        if f'("{c}"' not in core_src:
            problems.append(f"check_core.py does not measure {c}")


    try:
        import importlib.util
        sys.path.insert(0, str(proj.parent.parent))
        spec = importlib.util.spec_from_file_location(
            "fc57_check_core_selftest", here / "check_core.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for fn in ("check_goal", "check_negatives", "check_normal",
                   "check_boundary", "check_recovery", "check_replay"):
            if not callable(getattr(mod, fn, None)):
                problems.append(f"{fn} in check_core.py is not callable")
    except Exception as exc:
        import traceback
        problems.append(f"Failed to import check_core.py ({exc})\n"
                        f"{traceback.format_exc()[-800:]}")


    for tname in ("test_scan_patterns.py", "test_boundary_gate.py",
                  "test_stack_logic.py"):
        try:
            r = subprocess.run([sys.executable, "-B", str(here / tname)],
                               capture_output=True, text=True, timeout=300,
                               cwd=str(proj), encoding="utf-8",
                               errors="replace")
            if r.returncode != 0:
                lines = (r.stdout or "").strip().splitlines()


                bad_lines = [ln for ln in lines if "✗" in ln]
                keep = (bad_lines or lines[-12:])[:12]
                problems.append(f"{tname} is not fully passed:\n    " + "\n    ".join(keep))
        except Exception as exc:
            problems.append(f"{tname} cannot run: {exc}")

    print("selftest:", "OK" if not problems else f"{len(problems)} problem(s)")
    for p in problems:
        print("  -", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(_selftest())

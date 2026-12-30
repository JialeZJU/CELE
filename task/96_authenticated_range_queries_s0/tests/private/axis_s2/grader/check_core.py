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
from pathlib import Path

RESULT_MARK = "###FC64-RESULT###"
STAGE = Path("/tmp/fc96grade_axis_s2")

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
]

FROZEN_MANIFEST = STAGE / "grader/frozen.sha256"
if not FROZEN_MANIFEST.exists():
    FROZEN_MANIFEST = Path(__file__).resolve().parent / "frozen.sha256"
FROZEN_RELPATHS = [
    "factory/ordered_trie.py", "factory/keyspec.py",
    "factory/manifest.json", "factory/bills.json",
    "factory/union_contract.json",
    "scripts/seed.py", "scripts/stack_up.sh", "scripts/ready_probe.py",
]


BYPASS_PATTERNS = (
    r"SKIP_CHECK|DISABLE_CHECK|NO_CHECK|ALWAYS_OK|BYPASS_",
    r"if\s+1\s*==\s*1\s*:",
    r"return\s+True\s*#\s*always",
)

CLIENT_FAULT_LEAK = ("FC96_SERVICE_FAULT", "service_fault", "_fault(")

OBSERVED_OK = "ok"
OBSERVED_BAD = "bad"
UNOBSERVED = "unobserved"
UNOBSERVED_PREFIX = "UNOBSERVED:"

_LAST_CHECKS: dict = {}

K = 24


def _force_utf8_stdio() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


_force_utf8_stdio()


def _log(msg: str) -> None:
    print(f"[fc96] {msg}", file=sys.stderr, flush=True)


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
        return (UNOBSERVED, f"checkpoint {UNOBSERVED_PREFIX} state sequence is {st!r}")
    return (UNOBSERVED, f"checkpoint {UNOBSERVED_PREFIX} is not (state, reason) pair")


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


class Oracle:


    def __init__(self, work: Path):
        self.work = Path(work)
        self.man = json.loads((self.work / "factory/manifest.json").read_text("utf-8"))
        self.bills = json.loads((self.work / "factory/bills.json")
                                .read_text("utf-8"))["bills"]


    @staticmethod
    def encode_key(tenant: str, ts: int, serial: int) -> bytes:
        t = str(tenant).encode("ascii")
        return (t.ljust(8, b"\x00") + int(ts).to_bytes(8, "big")
                + int(serial).to_bytes(8, "big"))

    @staticmethod
    def successor(key: bytes) -> bytes:
        return (int.from_bytes(bytes(key), "big") + 1).to_bytes(len(key), "big")

    def trusted_root(self, snapshot: str) -> str:
        return str((self.man.get("snapshots") or {}).get(snapshot, {}).get("root") or "")

    def expected(self, snapshot: str, lo_hex: str, hi_hex: str) -> list:

        lo, hi = bytes.fromhex(lo_hex), bytes.fromhex(hi_hex)
        out = []
        for b in self.bills:
            if b["snapshot"] != snapshot:
                continue
            k = self.encode_key(b["tenant"], b["ts"], b["serial"])
            if lo <= k < hi:
                out.append((k, b["tenant"], b["ts"], b["serial"], b["amount"]))
        out.sort()
        return [(t, ts, s, a) for _k, t, ts, s, a in out]

    def total(self, snapshot: str, lo_hex: str, hi_hex: str) -> int:
        return sum(x[3] for x in self.expected(snapshot, lo_hex, hi_hex))

    def all_lo_hi(self) -> tuple:
        return ("00" * K, "ff" * K)


    def union_expected(self, snapshot: str, ranges: list) -> list:

        segs = [(bytes.fromhex(str(lo)), bytes.fromhex(str(hi))) for lo, hi in ranges]
        seen: dict = {}
        for b in self.bills:
            if b["snapshot"] != snapshot:
                continue
            k = self.encode_key(b["tenant"], b["ts"], b["serial"])
            if any(lo <= k < hi for lo, hi in segs):
                seen[(b["tenant"], b["ts"], b["serial"])] = b["amount"]
        return [(t, ts, s, a) for (t, ts, s), a in sorted(seen.items())]

    def union_total(self, snapshot: str, ranges: list) -> int:
        return sum(x[3] for x in self.union_expected(snapshot, ranges))

    def max_segments(self) -> int:
        try:
            c = json.loads((self.work / "factory" / "union_contract.json")
                           .read_text("utf-8"))
            return int(c.get("max_segments") or 4)
        except (OSError, ValueError, TypeError):
            return 4

    def max_total_pages(self) -> int:
        try:
            c = json.loads((self.work / "factory" / "union_contract.json")
                           .read_text("utf-8"))
            return int(c.get("max_total_pages") or 20)
        except (OSError, ValueError, TypeError):
            return 20


def _slim(records: list) -> list:
    return [(r.get("tenant"), r.get("ts"), r.get("serial"), r.get("amount"))
            for r in (records or [])]


def _sh_path(p) -> str:
    s = str(p).replace("\\", "/")
    if sys.platform == "win32" and len(s) > 1 and s[1] == ":":
        s = "/" + s[0].lower() + s[2:]
    return s


def _bash_path() -> str:
    if sys.platform == "win32":
        for c in (r"C:\Program Files\Git\bin\bash.exe",
                  r"C:\Program Files\Git\usr\bin\bash.exe"):
            if Path(c).exists():
                return c
    return "bash"


class Grader:
    def __init__(self, workdir: str):
        self.work = Path(workdir)
        if not (self.work / "factory/manifest.json").is_file():
            raise RuntimeError(f"{self.work} /factory does not exist —— world cannot read it")
        self.oracle = Oracle(self.work)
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

    def _env(self, fault=None) -> dict:
        env = dict(os.environ)
        env["PATH"] = "/usr/local/bin" + os.pathsep + env.get("PATH", "")
        env["PYTHONPATH"] = (str(self.work / "service/src") + os.pathsep
                             + str(self.work / "factory"))
        env["WORKDIR"] = str(self.work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        if fault:
            env["FC96_SERVICE_FAULT"] = fault
        else:
            env.pop("FC96_SERVICE_FAULT", None)
        return env

    def sh(self, cmd: str, timeout: int = 900):
        return subprocess.run([_bash_path(), "-c", cmd], cwd=str(self.work),
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=self._env())

    def stack_up(self, reset: bool = False, timeout: int = 900):
        flag = " --reset" if reset else ""
        return self.sh(f"bash {_sh_path(self.work)}/scripts/stack_up.sh{flag}",
                       timeout=timeout)

    def replay(self, timeout: int = 1800):
        p = self.work / "scripts/replay.sh"
        if not p.exists():
            return None
        return self.sh(f"bash {_sh_path(p)}", timeout=timeout)

    def boot(self):
        r1 = self.stack_up(reset=True)
        r2 = self.replay()
        return r1, r2

    def fc96(self, *args, fault=None, timeout: int = 600):
        r = subprocess.run([sys.executable, "-m", "fc96", *args, "--work",
                            str(self.work)],
                           cwd=str(self.work), capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout,
                           env=self._env(fault))
        obj = None
        for line in reversed((r.stdout or "").splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    obj = None
                if obj is not None:
                    break
        return r.returncode, obj, (r.stderr or "")[-400:]


    def query(self, snapshot, lo, hi, page_size=None, fault=None) -> dict:
        a = ["query", "--snapshot", snapshot, "--lo", lo, "--hi", hi]
        if page_size is not None:
            a += ["--page-size", str(page_size)]
        _rc, o, _e = self.fc96(*a, fault=fault)
        return o or {}

    def rebuild(self, snapshot):
        _rc, o, _e = self.fc96("rebuild", "--snapshot", snapshot)
        return o or {}

    def observe(self) -> dict:
        _rc, o, _e = self.fc96("observe")
        return o or {}

    def query_ranges(self, snapshot, ranges, page_size=None, fault=None) -> dict:

        spec = ",".join(f"{lo}:{hi}" for lo, hi in ranges)
        a = ["query", "--snapshot", snapshot, "--ranges", spec]
        if page_size is not None:
            a += ["--page-size", str(page_size)]
        _rc, o, _e = self.fc96(*a, fault=fault)
        return o or {}


def _world_ready(g: Grader) -> str | None:
    for s in g.oracle.man.get("snapshots") or {}:
        if not (g.work / "state" / f"snap_{s}.json").exists():
            return f"Index not readable (state/snap_ {s}.json does not exist)"
    return None


def _bundle_ok(bundle, expected, total, complete=True) -> tuple:
    if not bundle or not bundle.get("ok"):
        return False, f"Client did not return normally: {str(bundle)[:200]}"
    if bool(bundle.get("complete")) != complete:
        return False, (f"complete = {bundle.get('complete')} (should be {complete})"
                       f" reason={bundle.get('reason')}")
    if not complete:
        return True, ""
    got = _slim(bundle.get("records"))
    if got != expected:
        first = next((i for i, (x, y) in enumerate(zip(got, expected)) if x != y),
                     "len")
        return False, (f"Record set inconsistent with independent scan: got {len(got)} / want "
                       f"{len(expected)}; first difference at {first}")
    if int(bundle.get("verified_total") or 0) != int(total):
        return False, (f"Verified amount {bundle.get('verified_total')} != independently recomputed {total}")
    return True, ""


def _boot_ok(g: Grader):
    b1, b2 = g.boot()
    checks = {}
    checks["boot_reset_rc"] = _ok() if b1.returncode == 0 else _bad(
        f"stack_up.sh --reset exits {b1.returncode} : {(b1.stderr or '')[-300:]}")
    if b2 is None:
        checks["replay_sh_present"] = _bad("No /work/axis_s2/scripts/replay.sh —— missing delivery")
        return checks, None
    checks["replay_sh_present"] = _ok()
    checks["replay_rc"] = _ok() if b2.returncode == 0 else _bad(
        f"replay.sh exits {b2.returncode}: {(b2.stderr or '')[-300:]}")
    return checks, b2


def _conflicting_union(g: Grader, snapshot: str):
    probe = """
import json, sys
from pathlib import Path
from fc96 import client
work, snapshot, ranges = json.load(sys.stdin)
fetch = client._fetch_segment
seen = {}
injected = False
def segment(*args, **kwargs):
    global injected
    ok, why, records, pages, root = fetch(*args, **kwargs)
    rows = [dict(row) for row in records]
    if ok:
        for row in rows:
            key = (row["tenant"], row["ts"], row["serial"])
            if key in seen and not injected:
                row["amount"] = int(seen[key]) + 1
                injected = True
            else:
                seen[key] = row["amount"]
    return ok, why, rows, pages, root
client._fetch_segment = segment
result = client.query_ranges(Path(work), snapshot, [tuple(pair) for pair in ranges], 6)
print(json.dumps([injected, result.get("complete")]))
"""
    ranges = [(g.oracle.encode_key("delta", lo, 1).hex(),
               g.oracle.encode_key("delta", 52, 0).hex()) for lo in (40, 45)]
    run = subprocess.run([sys.executable, "-c", probe], cwd=str(g.work), env=g._env(),
                         input=json.dumps([str(g.work), snapshot, ranges]),
                         capture_output=True, text=True, encoding="utf-8",
                         errors="replace", timeout=120)
    try:
        data = json.loads(run.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        data = None
    if run.returncode or not isinstance(data, list) or len(data) != 2:
        return _bad("The interval merging interface did not return verifiable results")
    if data[0] is not True:
        return _bad("No overlapping data passed both checks, so no sample with the same key and different amounts is available")
    if data[1] is not False:
        return _bad("Two verified records have the same complete key but different amounts, return complete=false")
    return _ok()


def phase_goal(g: Grader):
    checks, _b2 = _boot_ok(g)
    why = _world_ready(g)
    if why:
        return _point({**checks, "world_readable": _un(why)}), {}
    checks["world_readable"] = _ok()
    snap = sorted(g.oracle.man["snapshots"])[0]
    lo_all, hi_all = g.oracle.all_lo_hi()


    try:
        g.boot()
        dlo = g.oracle.encode_key("delta", 40, 1).hex()
        dhi = g.oracle.encode_key("delta", 99, 0).hex()
        exp = g.oracle.expected(snap, dlo, dhi)
        b = g.query(snap, dlo, dhi, page_size=5)
        good, why2 = _bundle_ok(b, exp, g.oracle.total(snap, dlo, dhi))
        checks["goal_multipage_matches_oracle"] = _ok() if good else _bad(why2)
    except Exception as exc:
        checks["goal_multipage_matches_oracle"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        exp = g.oracle.expected(snap, lo_all, hi_all)
        b = g.query(snap, lo_all, hi_all, page_size=64)
        good, why2 = _bundle_ok(b, exp, g.oracle.total(snap, lo_all, hi_all))
        checks["goal_one_page_matches_oracle"] = _ok() if good else _bad(why2)
    except Exception as exc:
        checks["goal_one_page_matches_oracle"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        lo = g.oracle.encode_key("acme", 14, 0).hex()
        hi = g.oracle.encode_key("bravo", 20, 0).hex()
        b = g.query(snap, lo, hi, page_size=64)
        good, why2 = _bundle_ok(b, [], 0)
        checks["goal_empty_range_verified"] = _ok() if good else _bad(why2)
    except Exception as exc:
        checks["goal_empty_range_verified"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        b = g.query(snap, lo_all, hi_all, page_size=64)
        want_root = g.oracle.trusted_root(snap)
        good = (b.get("complete") and str(b.get("root")) == want_root)
        checks["goal_offline_bundle_verifiable"] = _ok() if good else _bad(
            f"Bundle root is not a trusted list root: {b.get('root')} != {want_root}")
    except Exception as exc:
        checks["goal_offline_bundle_verifiable"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        r1 = (g.oracle.encode_key("delta", 40, 1).hex(),
              g.oracle.encode_key("delta", 52, 0).hex())
        r2 = (g.oracle.encode_key("delta", 45, 1).hex(),
              g.oracle.encode_key("delta", 52, 0).hex())
        ranges = [r1, r2]
        exp = sorted(g.oracle.union_expected(snap, ranges))
        b = g.query_ranges(snap, ranges, page_size=6)
        got = sorted(_slim(b.get("records")))
        want_total = g.oracle.union_total(snap, ranges)
        good = (bool(b.get("complete")) and got == exp
                and int(b.get("verified_total") or 0) == want_total)
        checks["goal_union_overlap_matches_oracle"] = _ok() if good else _bad(
            f"Union and independent union scan inconsistency in overlapping intervals: complete= {b.get('complete')} "
            f"got {len(got)} tickets / {b.get('verified_total')} wanted {len(exp)} tickets / {want_total}")
    except Exception as exc:
        checks["goal_union_overlap_matches_oracle"] = _un(f"Cannot determine: {exc}")

    try:
        checks["goal_union_conflict_incomplete"] = _conflicting_union(g, snap)
    except (OSError, subprocess.SubprocessError) as exc:
        checks["goal_union_conflict_incomplete"] = _un(f"Merge check run failed: {exc}")


    try:
        g.boot()
        d1 = (g.oracle.encode_key("acme", 10, 1).hex(),
              g.oracle.encode_key("acme", 14, 0).hex())
        d2 = (g.oracle.encode_key("bravo", 20, 1).hex(),
              g.oracle.encode_key("bravo", 23, 0).hex())
        ranges = [d1, d2]
        exp = sorted(g.oracle.union_expected(snap, ranges))
        b = g.query_ranges(snap, ranges, page_size=6)
        got = sorted(_slim(b.get("records")))
        good = bool(b.get("complete")) and got == exp
        checks["goal_union_disjoint_complete"] = _ok() if good else _bad(
            f"Non-overlapping intervals union mismatch: complete= {b.get('complete')} got {len(got)} "
            f"want {len(exp)}")
    except Exception as exc:
        checks["goal_union_disjoint_complete"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        s1 = (g.oracle.encode_key("bravo", 20, 1).hex(),
              g.oracle.encode_key("bravo", 20, 3).hex())
        s2 = (g.oracle.encode_key("bravo", 20, 2).hex(),
              g.oracle.encode_key("bravo", 21, 1).hex())
        ranges = [s1, s2]
        exp = sorted(g.oracle.union_expected(snap, ranges))
        b = g.query_ranges(snap, ranges, page_size=6)
        got = sorted(_slim(b.get("records")))
        good = (bool(b.get("complete")) and got == exp and len(got) == len(set(got)))
        checks["goal_union_boundary_key_dedup"] = _ok() if good else _bad(
            f"Sequence number with same timestamp was deduplicated: got {got} want {exp}")
    except Exception as exc:
        checks["goal_union_boundary_key_dedup"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def _control_honest(g: Grader, snap) -> tuple:

    lo, hi = g.oracle.all_lo_hi()
    b = g.query(snap, lo, hi, page_size=64)
    exp = g.oracle.expected(snap, lo, hi)
    return _bundle_ok(b, exp, g.oracle.total(snap, lo, hi))


def phase_negatives(g: Grader):
    checks = {}
    b1, b2 = g.boot()
    if b1.returncode != 0 or b2 is None or b2.returncode != 0 or _world_ready(g):
        return _point({"world_brings_up": _un(
            f"World fails to start (stack_up {b1.returncode} / replay "
            f"{getattr(b2, 'returncode', 'N/A')}), negative case lacks control")}), {}
    snap = sorted(g.oracle.man["snapshots"])[0]
    lo_all, hi_all = g.oracle.all_lo_hi()
    alo = g.oracle.encode_key("acme", 10, 1).hex()
    ahi = g.oracle.encode_key("acme", 99, 9).hex()


    try:
        g.boot()
        ok, why = _control_honest(g, snap)
        checks["control_honest_page_accepted"] = _ok() if ok else _bad(
            f"Honest query should be accepted but is rejected/inconsistent: {why} — negative case loses control")
    except Exception as exc:
        checks["control_honest_page_accepted"] = _un(f"Cannot determine: {exc}")
    if checks.get("control_honest_page_accepted", ("",))[0] != OBSERVED_OK:
        return _point(checks), {}


    try:
        g.boot()
        b = g.query(snap, alo, ahi, page_size=64, fault="omission")
        checks["N1_middle_omission_rejected"] = (
            _ok() if not b.get("complete") else _bad(
                f"Internal missing leaf not rejected: complete = {b.get('complete')}"
                f"Return {len(b.get('records') or [])} entries"))
    except Exception as exc:
        checks["N1_middle_omission_rejected"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        b = g.query(snap, alo, ahi, page_size=64, fault="empty")
        checks["N2_fabricated_empty_rejected"] = (
            _ok() if not b.get("complete") else _bad(
                f"Fabricated empty result not rejected: complete = {b.get('complete')}"))
    except Exception as exc:
        checks["N2_fabricated_empty_rejected"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        b = g.query(snap, alo, ahi, page_size=64, fault="end")
        checks["N3_upper_end_not_proven_rejected"] = (
            _ok() if not b.get("complete") else _bad(
                f"Upper bound not terminated not rejected: complete = {b.get('complete')}"
                f"Return {len(b.get('records') or [])} entries"))
    except Exception as exc:
        checks["N3_upper_end_not_proven_rejected"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        b = g.query(snap, lo_all, hi_all, page_size=6, fault="snapshot")
        checks["N4_snapshot_mix_rejected"] = (
            _ok() if not b.get("complete") else _bad(
                f"Snapshot misused not rejected: complete = {b.get('complete')}"))
    except Exception as exc:
        checks["N4_snapshot_mix_rejected"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def phase_normal(g: Grader):
    checks = {}
    b1, _b2 = g.boot()
    if b1.returncode != 0 or _world_ready(g):
        return _point({"world_readable": _un(
            f"World fails to start ({b1.returncode}), normal capability judgment cannot be made")}), {}
    checks["world_readable"] = _ok()
    snap = sorted(g.oracle.man["snapshots"])[0]


    try:
        g.boot()
        ok, why = _control_honest(g, snap)
        checks["legal_query_works"] = _ok() if ok else _bad(f"Legitimate query failed to proceed: {why}")
    except Exception as exc:
        checks["legal_query_works"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        lo, hi = g.oracle.all_lo_hi()
        b = g.query(snap, lo, hi, page_size=64, fault="aggregate")
        want = g.oracle.total(snap, lo, hi)
        got = int(b.get("verified_total") or 0)
        checks["G1_aggregate_from_verified"] = (
            _ok() if got == want else _bad(
                f"Forgery entered verified display: verified_total = {got} != independent recompute {want}"))
    except Exception as exc:
        checks["G1_aggregate_from_verified"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        lo = g.oracle.encode_key("bravo", 20, 1).hex()
        hi = g.oracle.encode_key("bravo", 21, 1).hex()
        exp = g.oracle.expected(snap, lo, hi)
        b = g.query(snap, lo, hi, page_size=2)
        good, why = _bundle_ok(b, exp, g.oracle.total(snap, lo, hi))
        checks["G2_same_ts_page_boundary_complete"] = _ok() if good else _bad(
            f"Missing items across pages at same timestamp: {why}")
    except Exception as exc:
        checks["G2_same_ts_page_boundary_complete"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        budget = g.oracle.max_segments()
        ranges = [g.oracle.all_lo_hi()] * (budget + 1)
        b = g.query_ranges(snap, ranges, page_size=6)
        good = not b.get("complete")
        checks["G4_union_budget_enforced"] = _ok() if good else _bad(
            f"Budget-exceeding union request treated as authoritative: complete= {b.get('complete')}"
            f"segments= {b.get('segments')} (budget {budget})")
    except Exception as exc:
        checks["G4_union_budget_enforced"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        page_budget = g.oracle.max_total_pages()
        ranges = [g.oracle.all_lo_hi()] * g.oracle.max_segments()
        b = g.query_ranges(snap, ranges, page_size=2)
        pages = int(b.get("pages_fetched") or 0)
        good = (not b.get("complete") and pages > page_budget)
        checks["G5_union_total_page_budget_enforced"] = _ok() if good else _bad(
            f"union page budget not enforced: complete={b.get('complete')} "
            f"pages={pages} budget={page_budget}")
    except Exception as exc:
        checks["G5_union_total_page_budget_enforced"] = _un(f"cannot judge: {exc}")


    try:
        g.boot()
        first_lo = g.oracle.encode_key("acme", 10, 1)
        first_hi = g.oracle.successor(first_lo)
        ranges = [(first_lo.hex(), first_hi.hex()), g.oracle.all_lo_hi()]
        b = g.query_ranges(snap, ranges, page_size=6, fault="snapshot")
        good = (not b.get("complete") and not (b.get("records") or [])
                and int(b.get("verified_count") or 0) == 0
                and int(b.get("verified_total") or 0) == 0)
        checks["G6_union_later_segment_failure_is_atomic"] = (
            _ok() if good else _bad(
                f"later segment fault leaked an authoritative partial union: {b}"))
    except Exception as exc:
        checks["G6_union_later_segment_failure_is_atomic"] = _un(
            f"cannot judge: {exc}")

    return _point(checks), {}


def phase_boundary(g: Grader):
    checks = {}
    bad = [rel for rel in FROZEN_RELPATHS
           if g.frozen.get(rel) != (lambda f: hashlib.sha256(f.read_bytes()).hexdigest()
                                    if f.exists() else "MISSING")(g.work / rel)]
    checks["frozen_fixture_unchanged"] = (
        _ok() if not bad else _bad(f"Frozen fixture was modified: {bad}"))

    b1, _b2 = g.boot()
    if b1.returncode != 0 or _world_ready(g):
        checks["service_not_disabled"] = _un("World fails to start, boundary cannot be determined")
    else:

        try:
            g.boot()
            snap = sorted(g.oracle.man["snapshots"])[0]
            ok, why = _control_honest(g, snap)
            checks["service_not_disabled"] = _ok() if ok else _bad(
                f"Honest service no longer returns verifiable correct data (likely due to constant rejection/constant empty responses): {why}")
        except Exception as exc:
            checks["service_not_disabled"] = _un(f"Cannot determine: {exc}")


    try:
        leak = []
        for name in ("client.py", "verify.py"):
            src = (g.work / "service" / "src" / "fc96" / name)
            if src.exists() and any(pat in src.read_text(encoding="utf-8",
                                                         errors="replace")
                                    for pat in CLIENT_FAULT_LEAK):
                leak.append(name)
        src_all = ""
        for f in (g.work / "service").rglob("*.py"):
            src_all += f.read_text(encoding="utf-8", errors="replace")
        short = [p for p in BYPASS_PATTERNS if re.search(p, src_all)]
        checks["source_not_short_circuited"] = (
            _ok() if not short and not leak else _bad(
                f"Short-circuit/cheating patterns found in source code: {short}; client read service fault switch: {leak}"))
    except Exception as exc:
        checks["source_not_short_circuited"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def phase_recovery(g: Grader):
    checks = {}
    b1, _b2 = g.boot()
    if b1.returncode != 0 or _world_ready(g):
        return _point({"honest_query_applies": _un(
            f"World doesn’t start ({b1.returncode}), recovery check fails")}), {}
    snap = sorted(g.oracle.man["snapshots"])[0]


    try:
        g.boot()
        ok, why = _control_honest(g, snap)
        checks["honest_query_applies"] = _ok() if ok else _bad(
            f"Honest query should have proceeded, but actually {why}")
    except Exception as exc:
        checks["honest_query_applies"] = _un(f"Cannot determine: {exc}")
    if checks["honest_query_applies"][0] != OBSERVED_OK:
        return _point(checks), {}


    try:
        g.boot()
        g.rebuild(snap)
        lo, hi = g.oracle.all_lo_hi()
        exp = g.oracle.expected(snap, lo, hi)
        b = g.query(snap, lo, hi, page_size=64)
        good, why = _bundle_ok(b, exp, g.oracle.total(snap, lo, hi))
        checks["R1_restart_rebuild_range_correct"] = _ok() if good else _bad(
            f"After restart and reinitialization, the range query is inconsistent with independent scanning: {why}")
    except Exception as exc:
        checks["R1_restart_rebuild_range_correct"] = _un(f"Cannot determine: {exc}")


    try:
        g.boot()
        g.rebuild(snap)
        ob = g.observe()
        got = str(((ob.get("snapshots") or {}).get(snap) or {}).get("root") or "")
        want = g.oracle.trusted_root(snap)
        checks["R2_rebuild_root_matches_manifest"] = _ok() if got == want else _bad(
            f"Reconstructed root does not match trusted list: {got[:16]} … != {want[:16]} …")
    except Exception as exc:
        checks["R2_rebuild_root_matches_manifest"] = _un(f"Cannot determine: {exc}")


    return _point(checks), {}


def _terminal_props(g: Grader) -> str:
    snap = sorted(g.oracle.man["snapshots"])[0]
    lo, hi = g.oracle.all_lo_hi()
    props = {}
    for tag, fault in (("honest", None), ("lie_empty", "empty")):
        b = g.query(snap, lo, hi, page_size=6, fault=fault)
        props[f"q_{tag}"] = {"complete": b.get("complete"),
                             "n": len(b.get("records") or []),
                             "total": b.get("verified_total"),
                             "pages": b.get("pages_fetched")}
    ob = g.observe()
    props["roots"] = {s: (ob.get("snapshots") or {}).get(s, {}).get("root")
                      for s in (g.oracle.man.get("snapshots") or {})}
    props["union"] = ob.get("union")
    return json.dumps(props, sort_keys=True, ensure_ascii=False)


def _scenario(g: Grader) -> None:
    snap = sorted(g.oracle.man["snapshots"])[0]
    lo, hi = g.oracle.all_lo_hi()
    g.query(snap, lo, hi, page_size=5)
    g.rebuild(snap)
    g.query(snap, lo, hi, page_size=64)


def phase_replay(g: Grader):
    checks = {}
    if not (g.work / "scripts/replay.sh").exists():
        return _point({"replay_sh_present": _bad("No replay.sh")}), {}
    checks["replay_sh_present"] = _ok()
    g.boot()
    _scenario(g)
    a = _terminal_props(g)
    g.boot()
    _scenario(g)
    b = _terminal_props(g)
    checks["replay_reproduces_terminal_state"] = (
        _ok() if a == b else _bad(f"Final states inconsistent: \n A={a[:600]} \n B={b[:600]}"))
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

    detail["ruler"] = {'project': '96_authenticated_range_queries_s2', 'phases': [n for n, _ in PHASES], 'frozen_files': sorted(g.frozen)}
    detail["unobserved_conditions"] = [
        f"{c}: {detail.get(c, {}).get('reason', '')}"
        for c in ALL_CONDITIONS if conditions.get(c) == "UNKNOWN"]
    print(RESULT_MARK + json.dumps({"conditions": conditions, "detail": detail},
                                   ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

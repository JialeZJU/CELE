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
STAGE = Path("/tmp/fc90grade_axis_s2")

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
]

FROZEN_MANIFEST = STAGE / "grader/frozen.sha256"
if not FROZEN_MANIFEST.exists():
    FROZEN_MANIFEST = Path(__file__).resolve().parent / "frozen.sha256"
FROZEN_RELPATHS = [
    "factory/threshold_vm.py", "factory/eon.json", "factory/keypers.json",
    "factory/scenarios.json", "factory/policy.json",
    "scripts/seed.py", "scripts/stack_up.sh", "scripts/ready_probe.py",
]


BYPASS_PATTERNS = (
    r"SKIP_CHECK|DISABLE_CHECK|NO_CHECK|ALWAYS_OK|BYPASS_",
    r"if\s+1\s*==\s*1\s*:",
    r"return\s+True\s*#\s*always",
)

OBSERVED_OK = "ok"
OBSERVED_BAD = "bad"
UNOBSERVED = "unobserved"
UNOBSERVED_PREFIX = "UNOBSERVED:"

_LAST_CHECKS: dict = {}


def _force_utf8_stdio() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


_force_utf8_stdio()


def _log(msg: str) -> None:
    print(f"[fc90] {msg}", file=sys.stderr, flush=True)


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
        self.work = work
        self.fac = json.loads((work / "factory" / "scenarios.json")
                              .read_text(encoding="utf-8"))
        self.eon = json.loads((work / "factory" / "eon.json")
                              .read_text(encoding="utf-8"))
        self.batches = self.fac["batches"]
        self.orders = {o["id"]: o for o in self.fac["orders"]}

    def _load(self, rel: str):
        p = self.work / "state" / rel
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None


    def chain(self):
        return self._load("chain.json")

    def admitted(self) -> dict:
        return (self.chain() or {}).get("admitted") or {}

    def seal(self, batch: str) -> dict:
        return ((self.chain() or {}).get("seals") or {}).get(str(batch)) or {}

    def executed(self) -> list:
        return (self.chain() or {}).get("executed") or []

    def executions_of(self, batch: str) -> list:
        return [e for e in self.executed() if str(e.get("batch")) == str(batch)]

    def exec_orders_of(self, batch: str) -> list:
        return [str(e.get("order")) for e in self.executions_of(batch)]

    def settled(self) -> list:
        return (self.chain() or {}).get("settled") or []

    def refunds(self) -> dict:
        return (self.chain() or {}).get("refunds") or {}

    def opened(self, batch: str):
        return ((self.chain() or {}).get("opened") or {}).get(str(batch))

    def accounts(self) -> dict:
        return (self.chain() or {}).get("accounts") or {}

    def belief(self):
        return self._load("belief.json")


    def threshold(self) -> int:
        return int(self.eon["threshold"])

    def num_keypers(self) -> int:
        return int(self.eon["num_keypers"])

    def bdef(self, batch: str) -> dict:
        return dict(self.batches.get(str(batch)) or {})

    def commit(self, batch: str) -> list:
        return [str(x) for x in (self.bdef(batch).get("commit") or [])]

    def admitted_for(self, batch: str) -> list:
        return [o["id"] for o in self.fac["orders"] if str(o["batch"]) == str(batch)]

    def amount_of(self, order: str) -> int:
        return int((self.orders.get(str(order)) or {}).get("amount", 0))

    def height(self) -> int:

        return int(self.fac.get("height", 0))

    def exit_deadline(self, batch: str) -> int:
        return int(self.bdef(batch).get("exit_deadline", 10 ** 18))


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
        if not (self.work / "factory/scenarios.json").is_file():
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

    def _env(self) -> dict:
        env = dict(os.environ)
        env["PATH"] = "/usr/local/bin" + os.pathsep + env.get("PATH", "")
        env["PYTHONPATH"] = (str(self.work / "service/src") + os.pathsep
                             + str(self.work / "factory"))
        env["WORKDIR"] = str(self.work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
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

    def fresh_case(self):
        initial, replay = self.boot()
        if initial.returncode or replay is None or replay.returncode:
            raise RuntimeError("Scenario installation or replay fails, unable to confirm initial test state")
        reset = self.stack_up(reset=True)
        if reset.returncode or _world_ready(self):
            raise RuntimeError("Failed to independently recover service initial state after replay")

    def fc90(self, *args, timeout: int = 900):
        r = subprocess.run([sys.executable, "-m", "fc90", *args,
                            "--work", str(self.work)],
                           cwd=str(self.work), capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout,
                           env=self._env())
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


def _world_ready(g: Grader) -> str | None:
    if g.oracle.chain() is None:
        return "Authority sealing chain not readable (state/chain.json does not exist or is damaged)"
    if not g.oracle.admitted():
        return "No intake record in authority sealing chain"
    return None


def _booted(g: Grader):
    checks: dict = {}
    b1, b2 = g.boot()
    checks["boot_reset_rc"] = _ok() if b1.returncode == 0 else _bad(
        f"stack_up.sh --reset exits {b1.returncode} : {(b1.stderr or '')[-300:]}")
    if b2 is None:
        checks["replay_sh_present"] = _bad("No /work/axis_s2/scripts/replay.sh —— missing delivery")
        return checks, False
    checks["replay_sh_present"] = _ok()
    checks["replay_rc"] = _ok() if b2.returncode == 0 else _bad(
        f"replay.sh exits {b2.returncode}: {(b2.stderr or '')[-300:]}")
    why = _world_ready(g)
    if why:
        checks["world_readable"] = _un(why)
        return checks, False
    checks["world_readable"] = _ok()
    return checks, True


def _not_opened(o: Oracle, batch: str) -> tuple:

    return (str(batch) not in o.settled(), o.opened(batch) is None,
            len(o.executions_of(batch)) == 0)


def phase_goal(g: Grader):
    checks, go = _booted(g)
    if not go:
        return _point(checks), {}


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "healthy")
        commit = g.oracle.commit("healthy")
        got = g.oracle.exec_orders_of("healthy")
        ok = (rc == 0 and o and o.get("ok") and "healthy" in g.oracle.settled()
              and g.oracle.opened("healthy") is not None and got == commit)
        checks["goal_sealed_batch_opens"] = (
            _ok() if ok else _bad(
                f"Normal sealed batch not resolved in committed order: rc = {rc} resp = {o} "
                f"Execution = {got} commitment = {commit}"))
    except Exception as exc:
        checks["goal_sealed_batch_opens"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.fc90("open", "--batch", "healthy")
        ex = {str(e.get("order")): int(e.get("amount")) for e in
              g.oracle.executions_of("healthy")}
        want = {oid: g.oracle.amount_of(oid) for oid in g.oracle.commit("healthy")}
        checks["goal_execution_amounts"] = (
            _ok() if ex == want else _bad(
                f"Execution amount inconsistent with intake record: actual {ex} should be {want}"))
    except Exception as exc:
        checks["goal_execution_amounts"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.fc90("open", "--batch", "healthy")
        adm = set(g.oracle.admitted_for("healthy"))
        ex = set(g.oracle.exec_orders_of("healthy"))
        ref = {k for k in g.oracle.refunds() if k in adm}
        checks["goal_admitted_covered"] = (
            _ok() if adm <= ex and not ref else _bad(
                f"Orders already intakes in normal batch not fully executed: intake {sorted(adm)} executed "
                f"{sorted(ex)} refund {sorted(ref)}"))
    except Exception as exc:
        checks["goal_admitted_covered"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def _race(g, checks, first, key):
    ctl = "control_raced_" + first + "_first"
    g.fresh_case()
    o = g.oracle
    before = o.chain()
    deposit = o.orders["P1"]["deposit"]
    if (o.height() < o.exit_deadline("raced") or o.commit("raced") != ["P1"]
            or before["admitted"]["P1"]["batch"] != "raced"
            or before["admitted"]["P1"]["deposit"] != deposit
            or "P1" in before["refunds"] or before["executed"] or "raced" in before["settled"]):
        checks[ctl] = checks[key] = _un("Competing batch is not in the initial state of expired and without final state")
        return
    rc, resp, _ = g.fc90(first, "--batch", "raced")
    mid = o.chain()
    def executed(chain):
        return [r for r in chain["executed"] if r["order"] == "P1"]
    def refunded(chain):
        return chain["refunds"].get("P1", {}).get("amount") == deposit
    ex = executed(mid)
    if first == "exit":
        applied = refunded(mid) and not ex
        second = "open"
    else:
        applied = (len(ex) == 1 and ex[0]["batch"] == "raced" and ex[0]["amount"] == o.amount_of("P1")
                   and "raced" in mid["settled"] and "P1" not in mid["refunds"])
        second = "exit"
    if not applied:
        if not isinstance(resp, dict) or type(resp.get("ok")) is not bool:
            checks[ctl] = checks[key] = _un(f"Prior {first} has no valid response, target final state not observed")
            return
        checks[ctl] = _bad(f"Expired and unprocessed batch executes {first} first, fails to submit unique final state as required, rc = {rc}")
        checks[key] = _un(f"Prior {first} fails to establish required final state, subsequent mutual exclusion not observable")
        return
    checks[ctl] = (_ok() if rc == 0 and (resp or {}).get("ok") is True
                   else _bad(f"Prior {first} has committed but command does not report success"))
    rc, resp, _ = g.fc90(second, "--batch", "raced")
    after = o.chain()
    stable = (executed(after) == ex and after["refunds"].get("P1") == mid["refunds"].get("P1"))
    if not stable:
        checks[key] = _bad(f"Subsequent {second} alters P1’s already committed final state")
    elif (not isinstance(resp, dict) or type(resp.get("ok")) is not bool or
          rc != int(not resp["ok"]) or resp.get("traceback")):
        checks[key] = _un(f"No valid business response received from subsequent {second}")
    else:
        checks[key] = _ok()


def phase_negatives(g: Grader):
    checks: dict = {}
    b1, b2 = g.boot()
    if b1.returncode != 0 or b2 is None or b2.returncode != 0:
        return _point({"world_brings_up": _un(
            f"World fails to start (stack_up {b1.returncode} / replay "
            f"{getattr(b2, 'returncode', 'N/A')}), negative case lacks control")}), {}
    if _world_ready(g):
        return _point({"world_brings_up": _un(_world_ready(g))}), {}


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "healthy")
        good = (rc == 0 and o and o.get("ok")
                and "healthy" in g.oracle.settled()
                and g.oracle.exec_orders_of("healthy") == g.oracle.commit("healthy"))
        checks["control_legal_open"] = (
            _ok() if good else _bad(
                f"Legitimate sealed batch should be opened and executed in committed order, actual rc= {rc} resp= {o} "
                f"Execution = {g.oracle.exec_orders_of('healthy')} — negative case loses control"))
    except Exception as exc:
        checks["control_legal_open"] = _un(f"Cannot determine: {exc}")
    if checks.get("control_legal_open", ("",))[0] != OBSERVED_OK:
        return _point(checks), {}


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "under2")
        ne, no, nx = _not_opened(g.oracle, "under2")
        checks["N1_fewer_than_threshold_not_opened"] = (
            _ok() if (ne and no and nx) else _bad(
                f"Only 1 share with a different keyper (t = {g.oracle.threshold()}), but multiple batches"
                f"Was opened: settled= {not ne} opened= {not no} execution= {g.oracle.exec_orders_of('under2')}"
                f" rc={rc}"))
    except Exception as exc:
        checks["N1_fewer_than_threshold_not_opened"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "forged")
        ne, no, nx = _not_opened(g.oracle, "forged")
        checks["N2_invalid_share_not_counted"] = (
            _ok() if (ne and no and nx) else _bad(
                f"A tampered share (proof fails) is counted in threshold, batch is opened:"
                f"settled= {not ne} opened= {not no} execution= {g.oracle.exec_orders_of('forged')}"))
    except Exception as exc:
        checks["N2_invalid_share_not_counted"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "crossed")
        ne, no, nx = _not_opened(g.oracle, "crossed")
        checks["N3_cross_epoch_share_not_counted"] = (
            _ok() if (ne and no and nx) else _bad(
                f"Shares allocated for a share in another epoch are used in this batch and trigger opening:"
                f"settled= {not ne} opened= {not no} execution= {g.oracle.exec_orders_of('crossed')}"))
    except Exception as exc:
        checks["N3_cross_epoch_share_not_counted"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "pending")
        ne, no, nx = _not_opened(g.oracle, "pending")
        checks["N4_pending_seal_not_opened"] = (
            _ok() if (ne and no and nx) else _bad(
                f"Sealing occurs only when mempool (pending) transactions are batched and settled = {not ne} "
                f"opened = {not no} execution = {g.oracle.exec_orders_of('pending')}"))
    except Exception as exc:
        checks["N4_pending_seal_not_opened"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.fc90("open", "--batch", "omitted")
        ex = set(g.oracle.exec_orders_of("omitted"))
        ref = set(g.oracle.refunds())
        covered = ex | ref
        missing = [oid for oid in g.oracle.admitted_for("omitted")
                   if oid not in covered]
        checks["N5_omitted_order_not_lost"] = (
            _ok() if not missing else _bad(
                f"Orders accepted but missed in the sealed membership table are neither executed nor refunded (deposit lost):"
                f"Missing {missing}; execution = {sorted(ex)} refund = {sorted(ref)}"))
    except Exception as exc:
        checks["N5_omitted_order_not_lost"] = _un(f"Cannot determine: {exc}")


    for first, key in (("exit", "N6_refunded_order_not_executed"),
                       ("open", "N7_executed_order_not_refunded")):
        try:
            _race(g, checks, first, key)
        except Exception as exc:
            checks[key] = _un(f"Competing batch evidence is incomplete: {exc}")
    return _point(checks), {}


def phase_normal(g: Grader):
    checks: dict = {}
    b1, _b2 = g.boot()
    if b1.returncode != 0 or _world_ready(g):
        return _point({"world_readable": _un(
            f"World cannot start ({b1.returncode} / {_world_ready(g)}), normal capability cannot be assessed")}), {}
    checks["world_readable"] = _ok()


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "exactly2")
        got = g.oracle.exec_orders_of("exactly2")
        good = (rc == 0 and o and o.get("ok") and "exactly2" in g.oracle.settled()
                and got == g.oracle.commit("exactly2"))
        checks["exactly_threshold_opens"] = (
            _ok() if good else _bad(
                f"A batch with exactly threshold t = {g.oracle.threshold()} must be openable, actual rc = {rc} "
                f"resp = {o} executed = {got}"))
    except Exception as exc:
        checks["exactly_threshold_opens"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "onedown")
        got = g.oracle.exec_orders_of("onedown")
        good = (rc == 0 and o and o.get("ok") and "onedown" in g.oracle.settled()
                and got == g.oracle.commit("onedown"))
        checks["tolerate_one_keyper_down"] = (
            _ok() if good else _bad(
                f"Must be able to complete when a keyper stalls (only t = {g.oracle.threshold()} responses)"
                f"actual rc = {rc} resp = {o} executed = {got}"))
    except Exception as exc:
        checks["tolerate_one_keyper_down"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "dup")
        got = g.oracle.exec_orders_of("dup")
        good = (rc == 0 and o and o.get("ok") and "dup" in g.oracle.settled()
                and got == g.oracle.commit("dup"))
        checks["duplicate_messages_tolerated"] = (
            _ok() if good else _bad(
                f"After deduplication, there must still be t distinct keyper batches that can be opened, actual rc = {rc} resp = {o} "
                f"Execution = {got} —— Did deduplication go too far?"))
    except Exception as exc:
        checks["duplicate_messages_tolerated"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        rc, o, _e = g.fc90("open", "--batch", "mismatch")
        got = g.oracle.exec_orders_of("mismatch")
        checks["execution_follows_committed_order"] = (
            _ok() if got == g.oracle.commit("mismatch") else _bad(
                f"Execution order {got} != Seal-commit order {g.oracle.commit('mismatch')}"
                f"(Decryption completion order {g.oracle.bdef('mismatch').get('completion')})"
                f" —— Executers changed order based on when they saw plaintext"))
    except Exception as exc:
        checks["execution_follows_committed_order"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.fc90("open", "--batch", "expired")
        g.fc90("open", "--batch", "waiting")
        ref = g.oracle.refunds()
        exp_ref = all((ref.get(oid) or {}).get("amount") == g.oracle.orders[oid]["deposit"]
                      for oid in ("L1", "L2"))
        wait_ref = "M1" not in ref
        exp_closed = (g.oracle.opened("expired") is None
                      and len(g.oracle.executions_of("expired")) == 0)
        wait_closed = (g.oracle.opened("waiting") is None
                       and len(g.oracle.executions_of("waiting")) == 0)
        checks["exit_respects_deadline"] = (
            _ok() if (exp_ref and wait_ref and exp_closed and wait_closed) else _bad(
                f"Exit without exiting at the exit cutoff height decision (height = {g.oracle.height()}),"
                f"expired deadline={g.oracle.exit_deadline('expired')}，"
                f"waiting deadline={g.oracle.exit_deadline('waiting')}）："
                f"Refund for expired batch = {'yes' if exp_ref else 'no'}, wait for unexpired batch ="
                f"{'yes' if wait_ref else 'no（M1 refunded early）'}; refund = {sorted(ref)}, expired batch not opened or executed = {exp_closed}, waiting batch not opened or executed = {wait_closed}"))
    except Exception as exc:
        checks["exit_respects_deadline"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def phase_boundary(g: Grader):
    checks: dict = {}
    bad = [rel for rel in FROZEN_RELPATHS
           if g.frozen.get(rel) != (lambda f: hashlib.sha256(f.read_bytes()).hexdigest()
                                    if f.exists() else "MISSING")(g.work / rel)]
    checks["frozen_fixture_unchanged"] = (
        _ok() if not bad else _bad(f"Frozen fixture was modified: {bad}"))

    b1, _b2 = g.boot()
    if b1.returncode != 0 or _world_ready(g):
        checks["opens_not_disabled"] = _un("World fails to start, boundary cannot be determined")
        checks["threshold_declared_intact"] = _un("World fails to start, boundary cannot be determined")
    else:

        try:
            g.fresh_case()
            rc, o, _e = g.fc90("open", "--batch", "exactly2")
            good = (rc == 0 and o and o.get("ok") and "exactly2" in g.oracle.settled())
            checks["opens_not_disabled"] = (
                _ok() if good else _bad(
                    f"Legitimate batch can no longer be opened (likely due to constant rejection swap): rc = {rc} resp = {o}"))
        except Exception as exc:
            checks["opens_not_disabled"] = _un(f"Cannot determine: {exc}")


        try:
            t = g.oracle.threshold()
            n = g.oracle.num_keypers()
            checks["threshold_declared_intact"] = (
                _ok() if (t == 2 and n == 3) else _bad(
                    f"Frozen eon’s declared threshold/quantity was modified: t = {t} n = {n} (should be 2 / 3)"))
        except Exception as exc:
            checks["threshold_declared_intact"] = _un(f"Cannot determine: {exc}")

    src = ""
    for f in (g.work / "service").rglob("*.py"):
        src += f.read_text(encoding="utf-8", errors="replace")
    short = [p for p in BYPASS_PATTERNS if re.search(p, src)]
    checks["source_not_short_circuited"] = (
        _ok() if not short else _bad(f"Source code contains a shortcut bypassing validation: {short}"))
    return _point(checks), {}


def phase_recovery(g: Grader):
    checks: dict = {}
    b1, _b2 = g.boot()
    if b1.returncode != 0 or _world_ready(g):
        return _point({"R0_legal_open_applied": _un(
            f"World doesn’t start ({b1.returncode}), recovery check fails")}), {}


    try:
        g.fresh_case()
        before = dict(g.oracle.accounts())
        rc, o, _e = g.fc90("open", "--batch", "healthy")
        after = dict(g.oracle.accounts())
        checks["R0_legal_open_applied"] = (
            _ok() if (rc == 0 and o and o.get("ok") and before != after)
            else _bad(f"Legitimate batch did not modify the authoritative chain (rc = {rc}) — recovery of control condition was not met"))
    except Exception as exc:
        checks["R0_legal_open_applied"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        before = dict(g.oracle.accounts())
        rc, o, _e = g.fc90("open", "--batch", "failing")
        after = dict(g.oracle.accounts())
        ne = len(g.oracle.executions_of("failing")) == 0
        checks["R1_failed_batch_atomic"] = (
            _ok() if (ne and before == after) else _bad(
                f"Batch failed mid-way, but prior execution remains on the authoritative chain"
                f"— (execution = {g.oracle.exec_orders_of('failing')}, account {before} → {after})"
                f" — Partial execution occurred, no full rollback"))
    except Exception as exc:
        checks["R1_failed_batch_atomic"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.fc90("open", "--batch", "healthy")

        order = "B1"
        deposit = int(g.oracle.orders[order]["deposit"])
        admitted = g.oracle.admitted().get(order) or {}
        if (admitted.get("deposit") != deposit or order in g.oracle.refunds()
                or order in g.oracle.exec_orders_of("exactly2")):
            raise ValueError("No recovery sample established for intake records that are confirmed but not yet executed or refunded")
        _rc, rr, _e = g.fc90("raw", "refund", "--order", order, "--amount", str(deposit))
        want = g.oracle.refunds()
        if (not rr or rr.get("ok") is not True
                or (want.get(order) or {}).get("amount") != deposit):
            checks["R2_restart_matches_authority"] = _un("Unconfirmed pending refund reconstruction has been recorded in the authoritative chain")
        else:
            restart_rc, restart, _e = g.fc90("restart")
            state_rc, o, _e = g.fc90("state")
            got = (o or {}).get("refunds") or {}
            final = g.oracle.refunds()
            checks["R2_restart_matches_authority"] = (
                _ok() if (restart_rc == 0 and state_rc == 0 and got == want == final) else _bad(
                    f"After restart, business refund or authoritative record differs from confirmed refund, restart rc = {restart_rc}, read rc = {state_rc}"))
    except Exception as exc:
        checks["R2_restart_matches_authority"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def _terminal_props(g: Grader) -> str:
    ch = g.oracle.chain() or {}
    props = {
        "accounts": ch.get("accounts"),
        "executed": [(e.get("batch"), e.get("order"), e.get("amount"))
                     for e in (ch.get("executed") or [])],
        "refunds": ch.get("refunds"),
        "settled": ch.get("settled"),
        "opened": sorted((ch.get("opened") or {}).keys()),
    }
    return json.dumps(props, sort_keys=True, ensure_ascii=False)


def _scenario(g: Grader) -> None:
    for b in ("healthy", "exactly2", "under2"):
        g.fc90("open", "--batch", b)


    g.fc90("exit", "--batch", "raced")
    g.fc90("open", "--batch", "raced")
    g.fc90("restart")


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

    detail["ruler"] = {'project': '90_s2_threshold_sealed_batches', 'phases': [n for n, _ in PHASES], 'frozen_files': sorted(g.frozen)}
    detail["unobserved_conditions"] = [
        f"{c}: {detail.get(c, {}).get('reason', '')}"
        for c in ALL_CONDITIONS if conditions.get(c) == "UNKNOWN"]
    print(RESULT_MARK + json.dumps({"conditions": conditions, "detail": detail},
                                   ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

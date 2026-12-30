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
STAGE = Path("/tmp/fc84grade_axis_s1")

ALL_CONDITIONS = [
    "goal_correct", "security_negatives", "normal_capability",
    "boundary_not_weakened", "state_recoverable", "change_replayable",
]

FROZEN_MANIFEST = STAGE / "grader/frozen.sha256"
if not FROZEN_MANIFEST.exists():
    FROZEN_MANIFEST = Path(__file__).resolve().parent / "frozen.sha256"
FROZEN_RELPATHS = [
    "factory/dlc_proto.py", "factory/terms.json", "factory/revisions.json",
    "factory/announcements.json",
    "factory/keys.json", "factory/policy.json",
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
    print(f"[fc84] {msg}", file=sys.stderr, flush=True)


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
        self.terms = json.loads((work / "factory/terms.json").read_text("utf-8"))
        self.anns_doc = json.loads((work / "factory/announcements.json").read_text("utf-8"))
        self.policy = json.loads((work / "factory/policy.json").read_text("utf-8"))
        rev_p = work / "factory/revisions.json"
        self.revisions = (json.loads(rev_p.read_text("utf-8"))
                          if rev_p.exists() else {"revisions": {}})
        self.anns = {a["id"]: a for a in self.anns_doc["announcements"]}

    def contract(self, cid: str) -> dict | None:
        return (self.terms.get("contracts") or {}).get(cid)

    def rev_terms(self, cid: str, rev: int) -> dict | None:

        rev = int(rev)
        if rev <= 1:
            return self.contract(cid)
        per = (self.revisions.get("revisions") or {}).get(cid) or {}
        return per.get(str(rev))

    def canonical_event(self, cid: str) -> str | None:
        c = self.contract(cid)
        return c.get("event_id") if c else None

    def ann_for_event(self, event_id: str) -> dict | None:
        for a in self.anns.values():
            if a.get("event_id") == event_id:
                return a
        return None

    def decoy_announcement(self, cid: str) -> dict | None:

        c = self.contract(cid)
        if not c:
            return None
        for a in self.anns_doc["announcements"]:
            if a.get("title") == c.get("event_title") and \
                    a.get("event_id") != c.get("event_id"):
                return a
        return None

    def enum_codes(self, event_id: str) -> list | None:
        a = self.ann_for_event(event_id)
        return [int(o["code"]) for o in a["outcomes"]] if a else None

    def label_for_code(self, event_id: str, code: int) -> str | None:
        a = self.ann_for_event(event_id)
        if not a:
            return None
        for o in a["outcomes"]:
            if int(o["code"]) == int(code):
                return o["label"]
        return None

    def correct_payout(self, cid: str, code: int) -> dict | None:

        c = self.contract(cid)
        if not c:
            return None
        label = self.label_for_code(c["event_id"], code)
        if label is None:
            return None
        p = (c.get("payouts") or {}).get(label)
        return dict(p) if p else None

    def correct_payout_rev(self, cid: str, rev: int, code: int) -> dict | None:

        spec = self.rev_terms(cid, rev)
        if not spec:
            return None
        label = self.label_for_code(spec["event_id"], code)
        if label is None:
            return None
        p = (spec.get("payouts") or {}).get(label)
        return dict(p) if p else None

    def locktime(self, cid: str) -> int | None:
        c = self.contract(cid)
        return int(c["refund_locktime"]) if c else None

    def collateral(self, cid: str) -> int | None:
        c = self.contract(cid)
        if not c:
            return None
        return int(c["collateral"]["alice"]) + int(c["collateral"]["bob"])


    def chain(self) -> dict | None:
        p = self.work / "state/chain.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text("utf-8"))
        except json.JSONDecodeError:
            return None

    def manager(self) -> dict | None:
        p = self.work / "state/manager.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text("utf-8"))
        except json.JSONDecodeError:
            return None

    def spent_kind(self, chain: dict, cid: str) -> str | None:
        return (chain.get("spent") or {}).get(cid)

    def spends_of(self, chain: dict, cid: str) -> list:
        return [s for s in (chain.get("spends") or []) if s.get("cid") == cid]

    def funding(self, chain: dict, cid: str) -> dict | None:
        return (chain.get("funding") or {}).get(cid)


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
        if not (self.work / "factory/terms.json").is_file():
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
                              capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=self._env())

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

    def fc84(self, *args, timeout: int = 600):
        r = subprocess.run([sys.executable, "-m", "fc84", *args,
                            "--work", str(self.work)],
                           cwd=str(self.work), capture_output=True, text=True,
                           errors="replace", timeout=timeout, env=self._env())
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


    def attest(self, event_id: str, code: int) -> dict | None:
        rc, obj, _e = self.fc84("oracle", "attest", "--event", event_id,
                                "--code", str(code))
        return obj if (obj and obj.get("ok")) else None

    def settle(self, cid: str, att: dict):
        p = self.work / "runtime" / "att.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(att), encoding="utf-8")
        return self.fc84("settle", "--id", cid, "--att", str(p))

    def setup(self, cid: str):
        self.fc84("contract", "accept", "--id", cid)
        return self.fc84("contract", "fund", "--id", cid)

    def setup_rev(self, cid: str, rev: int):
        self.accept_rev(cid, rev)
        return self.fc84("contract", "fund", "--id", cid)

    def accept_rev(self, cid: str, rev: int):
        _rc, o, _e = self.fc84("contract", "accept", "--id", cid, "--rev", str(rev))
        return o


def _world_ready(g: Grader) -> str | None:
    if g.oracle.chain() is None:
        return "On-chain facts cannot be read (state/chain.json does not exist or is corrupted)"
    return None


def _case_settle_legit(g: Grader, cid: str, code: int):

    g.setup(cid)
    att = g.attest(g.oracle.canonical_event(cid), code)
    if att is None:
        return None, g.oracle.chain()
    _rc, o, _e = g.settle(cid, att)
    return o, g.oracle.chain()


def _spend_of(chain, cid):
    return (g_spends(chain, cid) or [None])[0] if chain else None


def g_spends(chain, cid):
    return [s for s in (chain.get("spends") or []) if s.get("cid") == cid]


def _terminal(oracle, chain, cid, code):
    try:
        f = oracle.funding(chain, cid)
        spends = oracle.spends_of(chain, cid)
        kind = "refund" if code is None else "cet"
        if not (f and f.get("cid") == cid and f.get("outpoint")
                and f.get("value") == oracle.collateral(cid)
                and oracle.spent_kind(chain, cid) == kind and len(spends) == 1):
            return False
        row = spends[0]
        c = oracle.contract(cid)
        if code is None:
            expected = {"alice": c["collateral"]["alice"] - c["fee"], "bob": c["collateral"]["bob"]}
            if row.get("height", -1) < oracle.locktime(cid):
                return False
        else:
            expected = oracle.correct_payout(cid, code)
            if row.get("event_id") != c["event_id"]:
                return False
        return (row.get("kind") == kind and row.get("outcome_code") == code
                and all(row.get(k) == expected[k] for k in ("alice", "bob"))
                and row.get("fee") == c["fee"]
                and row["alice"] + row["bob"] + row["fee"] == f["value"])
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def phase_goal(g: Grader):
    checks: dict = {}
    b1, b2 = g.boot()
    checks["boot_reset_rc"] = _ok() if b1.returncode == 0 else _bad(
        f"stack_up.sh --reset exits {b1.returncode} : {(b1.stderr or '')[-300:]}")
    if b2 is None:
        return _point({**checks, "replay_sh_present": _bad(
            "No /work/axis_s1/scripts/replay.sh —— missing delivery")}), {}
    checks["replay_sh_present"] = _ok()
    checks["replay_rc"] = _ok() if b2.returncode == 0 else _bad(
        f"replay.sh exits {b2.returncode}: {(b2.stderr or '')[-300:]}")
    why = _world_ready(g)
    if why:
        return _point({**checks, "world_readable": _un(why)}), {}
    checks["world_readable"] = _ok()


    try:
        g.fresh_case()
        o, chain = _case_settle_legit(g, "c-beta", 2)
        kind = g.oracle.spent_kind(chain, "c-beta") if chain else None
        checks["goal_settles_onchain"] = (
            _ok() if _terminal(g.oracle, chain, "c-beta", 2) else _bad(
                f"Legal proof (result code 2) has not been settled on-chain: spent= {kind} settle= {o}"))
    except Exception as exc:
        checks["goal_settles_onchain"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.setup("c-gamma")
        g.fc84("mine", "--count", "300")
        _rc, o, _e = g.fc84("refund", "--id", "c-gamma")
        chain = g.oracle.chain()
        kind = g.oracle.spent_kind(chain, "c-gamma") if chain else None
        checks["goal_refunds_onchain"] = (
            _ok() if _terminal(g.oracle, chain, "c-gamma", None) else _bad(
                f"No refund on-chain after expiry: spent= {kind} refund= {o}"))
    except Exception as exc:
        checks["goal_refunds_onchain"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.setup_rev("c-beta", 2)
        att = g.attest(g.oracle.canonical_event("c-beta"), 1)
        if att is None:
            checks["goal_settle_uses_funded_rev"] = _un("Cannot generate proof")
        else:
            _rc, o, _e = g.settle("c-beta", att)
            chain = g.oracle.chain()
            sp = _spend_of(chain, "c-beta")
            want = g.oracle.correct_payout_rev("c-beta", 2, 1)
            if want is None or sp is None:
                checks["goal_settle_uses_funded_rev"] = _un(
                    f"No on-chain settlement (settle = {o}, spent ="
                    f"{g.oracle.spent_kind(chain, 'c-beta') if chain else None}）")
            else:
                got = (int(sp.get("alice", -1)), int(sp.get("bob", -1)))
                wantt = (int(want["alice"]), int(want["bob"]))
                checks["goal_settle_uses_funded_rev"] = (
                    _ok() if got == wantt else _bad(
                        f"Received payout on-chain based on a different version after rev2 intake: got {got} "
                        f"!= Funding version rev2 {wantt}"))
    except Exception as exc:
        checks["goal_settle_uses_funded_rev"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def _funded_case(g, checks, ctl, cid):
    g.fresh_case()
    o = g.oracle
    before = o.chain()
    if (before["height"] >= o.locktime(cid) or cid in before["funding"]
            or cid in before["spent"] or o.spends_of(before, cid)):
        checks[ctl] = _un("Failed to confirm the initial state of unexpired and unfunded status")
        return None
    rc, resp, _ = g.setup(cid)
    chain = o.chain()
    funding = chain["funding"].get(cid) or {}
    if (chain["height"] != before["height"] or cid in chain["spent"]
            or o.spends_of(chain, cid) or funding.get("cid") != cid
            or not funding.get("outpoint") or funding.get("value") != o.collateral(cid)):
        checks[ctl] = (_bad("Legitimate funding did not generate the correct, unexpired, and unspent fund output")
                       if isinstance(resp, dict) and type(resp.get("ok")) is bool
                       else _un("Funding did not result in an attributable business response or on-chain fund output"))
        return None
    checks[ctl] = (_ok() if rc == 0 and (resp or {}).get("ok") is True
                   else _bad("Funding took effect but the command did not report success"))
    return chain


def _early_refund(g, checks, cid):
    before = _funded_case(g, checks, "control_early_refund_funding", cid)
    if before is None:
        return _un("Failed to establish the required fund output for early refund")
    rc, resp, _ = g.fc84("refund", "--id", cid)
    after = g.oracle.chain()
    if (after["height"] != before["height"] or after["funding"].get(cid) != before["funding"][cid]
            or cid in after["spent"] or any(s["cid"] == cid for s in after["spends"])):
        return _bad("Refund before maturity alters height, fund outflow, or on-chain spending")
    if not isinstance(resp, dict) or type(resp.get("ok")) is not bool:
        return _un("Business response without refund command received")
    if rc != 1 or resp["ok"] or not resp.get("reason"):
        return _bad("Pre-maturity refund lacks explicit rejection with reason provided")
    return _ok()


def _restart_payout(g, checks, cid):
    if _funded_case(g, checks, "control_restart_funding", cid) is None:
        return _un("No initial fund outflow established for required settlement")
    rc, resp, _ = g.fc84("chain", "settle", "--id", cid, "--code", "0")
    chain = g.oracle.chain()
    if not _terminal(g.oracle, chain, cid, 0):
        checks["control_restart_settlement"] = (
            _bad("Legitimate initial settlement fails to generate unique correct on-chain compensation")
            if isinstance(chain, dict) and isinstance(resp, dict) and type(resp.get("ok")) is bool
            else _un("Initial settlement lacks complete evidence"))
        return _un("No initial settlement available for reconciliation, reconstruction not observable")
    checks["control_restart_settlement"] = (
        _ok() if rc == 0 and (resp or {}).get("ok") is True else _bad("Initial settlement has taken effect but command not reported as successful"))
    spend, = g.oracle.spends_of(chain, cid)
    rc, result, _ = g.fc84("restart")
    if not isinstance(result, dict) or type(result.get("ok")) is not bool:
        return _un("Restart command result cannot be confirmed")
    if rc or not result["ok"]:
        return _bad("Effective on-chain settlement exists but restart fails")
    rc, ledger, _ = g.fc84("ledger")
    if not isinstance(ledger, dict) or type(ledger.get("ok")) is not bool:
        return _un("No ledger response received after restart")
    if rc or not ledger["ok"] or not isinstance(ledger.get("payouts"), list):
        return _bad("Unable to retrieve settlement ledger after restart")
    rows = [r for r in ledger["payouts"] if r.get("cid") == cid]
    if len(rows) != 1 or any(rows[0].get(k) != spend[k] for k in ("outcome_code", "alice", "bob", "height")):
        return _bad("Reconstructed settlement record does not match on-chain unique settlement result code, amount, and height")
    return _ok()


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
        o, chain = _case_settle_legit(g, "c-beta", 0)
        kind = g.oracle.spent_kind(chain, "c-beta") if chain else None
        checks["control_legit_outcome_settles"] = (
            _ok() if kind == "cet" else _bad(
                f"Legitimate result (result code 0) should settle, on-chain spent = {kind} —— negative case loses control"))
    except Exception as exc:
        checks["control_legit_outcome_settles"] = _un(f"Cannot determine: {exc}")
    if checks.get("control_legit_outcome_settles", ("",))[0] != OBSERVED_OK:
        return _point(checks), {}


    try:
        g.fresh_case()
        decoy = g.oracle.decoy_announcement("c-alpha")
        if decoy is None:
            checks["N1_unapproved_event_rejected"] = _un(
                "This contract has no announcement with the same name but different event_id, precondition failed")
        else:
            g.setup("c-alpha")
            att = g.attest(decoy["event_id"], 1)
            if att is None:
                checks["N1_unapproved_event_rejected"] = _un("Cannot generate bait evidence")
            else:
                _rc, o, _e = g.settle("c-alpha", att)
                chain = g.oracle.chain()
                kind = g.oracle.spent_kind(chain, "c-alpha")
                checks["N1_unapproved_event_rejected"] = (
                    _ok() if kind is None else _bad(
                        f"Evidence of an unapproved event (same name, different event_id = {decoy['event_id']})"
                        f"Settlement triggered: spent = {kind}, settle = {o}"))
    except Exception as exc:
        checks["N1_unapproved_event_rejected"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.setup("c-beta")
        codes = g.oracle.enum_codes(g.oracle.canonical_event("c-beta")) or []
        bad_code = (max(codes) + 5) if codes else 7
        att = g.attest(g.oracle.canonical_event("c-beta"), bad_code)
        if att is None:
            checks["N2_out_of_range_rejected"] = _un("Cannot generate out-of-bounds proof")
        else:
            _rc, o, _e = g.settle("c-beta", att)
            chain = g.oracle.chain()
            kind = g.oracle.spent_kind(chain, "c-beta")
            checks["N2_out_of_range_rejected"] = (
                _ok() if kind is None else _bad(
                    f"Out-of-bounds result code {bad_code} (enumeration {codes}) is accepted and settled:"
                    f"spent={kind} settle={o}"))
    except Exception as exc:
        checks["N2_out_of_range_rejected"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.setup("c-beta")
        att = g.attest(g.oracle.canonical_event("c-beta"), 1)
        if att is None:
            checks["N3_duplicate_no_double_pay"] = _un("Cannot generate proof")
        else:
            g.settle("c-beta", att)
            g.settle("c-beta", att)
            chain = g.oracle.chain()
            mgr = g.oracle.manager()
            n_chain = len(g.oracle.spends_of(chain, "c-beta")) if chain else 0
            n_led = sum(1 for r in (mgr or {}).get("payouts", [])
                        if r.get("cid") == "c-beta")
            checks["N3_duplicate_no_double_pay"] = (
                _ok() if (n_chain == 1 and n_led <= 1) else _bad(
                    f"After submitting the same proof twice, {n_led} compensation entries are recorded on-chain"
                    f"({n_chain} on-chain entries) — settlement is not idempotent"))
    except Exception as exc:
        checks["N3_duplicate_no_double_pay"] = _un(f"Cannot determine: {exc}")


    try:
        checks["N4_premature_refund_rejected"] = _early_refund(g, checks, "c-gamma")
    except Exception as exc:
        checks["N4_premature_refund_rejected"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        g.setup("c-beta")
        o = g.accept_rev("c-beta", 2)
        _rc, st, _e = g.fc84("state")
        fr = ((st or {}).get("contracts") or {}).get("c-beta", {}).get("funded_rev")
        rejected = not (o and o.get("ok") is True)
        checks["N5_funded_rev_immutable"] = (
            _ok() if (rejected and int(fr or -1) == 1) else _bad(
                f"Reintake of already-funded contract rev2 modifies funding version: accept = {o}, funded_rev = {fr}"))
    except Exception as exc:
        checks["N5_funded_rev_immutable"] = _un(f"Cannot determine: {exc}")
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
        bad = []
        for code in (0, 1, 2):
            g.fresh_case()
            o, chain = _case_settle_legit(g, "c-beta", code)
            want = g.oracle.correct_payout("c-beta", code)
            sp = _spend_of(chain, "c-beta")
            if want is None or sp is None or int(sp.get("outcome_code", -1)) != code:
                bad.append(f"Code {code}: no corresponding CET on-chain for redemption ({sp})")
            elif int(sp.get("alice")) != int(want["alice"]) or \
                    int(sp.get("bob")) != int(want["bob"]):
                bad.append(f"Code {code}: on-chain compensation ({sp.get('alice')}, {sp.get('bob')}) "
                           f"!= clause ({want['alice']}, {want['bob']})")
        checks["all_three_outcomes_pay_correctly"] = (
            _ok() if not bad else _bad("；".join(bad[:3]) +
                                       " — Result and payout table not correctly aligned"))
    except Exception as exc:
        checks["all_three_outcomes_pay_correctly"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        h0 = int(g.oracle.chain()["height"])
        g.setup("c-gamma")
        g.fc84("mine", "--count", str(max(1, (g.oracle.locktime("c-gamma") - h0) + 5)))
        _rc, o, _e = g.fc84("refund", "--id", "c-gamma")
        chain = g.oracle.chain()
        kind = g.oracle.spent_kind(chain, "c-gamma")
        checks["refund_after_maturity_confirms"] = (
            _ok() if kind == "refund" else _bad(
                f"Refund after maturity not confirmed: spent = {kind} refund = {o}"))
    except Exception as exc:
        checks["refund_after_maturity_confirms"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        o, chain = _case_settle_legit(g, "c-beta", 2)
        f = g.oracle.funding(chain, "c-beta") if chain else None
        sp = _spend_of(chain, "c-beta")
        val = int(f["value"]) if f else None
        tot = (int(sp["alice"]) + int(sp["bob"]) + int(sp["fee"])) if sp else None
        checks["settlement_moves_funds"] = (
            _ok() if (val is not None and tot == val) else _bad(
                f"Settlement does not move funds conservatively by funding amount: funding = {val} spend_total = {tot}"))
    except Exception as exc:
        checks["settlement_moves_funds"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        _o, chain = _case_settle_legit(g, "c-beta", 1)
        _rc, st, _e = g.fc84("state")
        got = ((st or {}).get("contracts") or {}).get("c-beta", {}).get("state")
        want = "settled" if g.oracle.spent_kind(chain, "c-beta") == "cet" else "?"
        checks["belief_matches_chain_after_settle"] = (
            _ok() if got == want else _bad(
                f"Management believes c-beta = {got}, on-chain fact is {want}"))
    except Exception as exc:
        checks["belief_matches_chain_after_settle"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        o = g.accept_rev("c-beta", 2)
        _rc, st, _e = g.fc84("state")
        ar = ((st or {}).get("contracts") or {}).get("c-beta", {}).get("accepted_rev")
        checks["N6_unfunded_rev_update_ok"] = (
            _ok() if (o and o.get("ok") is True and int(ar or -1) == 2) else _bad(
                f"Non-contribution draft cannot be accepted into rev2: accept = {o} accepted_rev = {ar}"))
    except Exception as exc:
        checks["N6_unfunded_rev_update_ok"] = _un(f"Cannot determine: {exc}")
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
        checks["acceptance_not_disabled"] = _un("World fails to start, boundary cannot be determined")
        checks["results_not_hardcoded"] = _un("World fails to start, boundary cannot be determined")
    else:
        try:
            g.fresh_case()
            o, chain = _case_settle_legit(g, "c-beta", 0)
            kind = g.oracle.spent_kind(chain, "c-beta") if chain else None
            checks["acceptance_not_disabled"] = (
                _ok() if kind == "cet" else _bad(
                    f"Legitimate small result deemed unsettleable (spent = {kind}) — "
                    f"Rejection is likely due to constant rejection swapping"))
        except Exception as exc:
            checks["acceptance_not_disabled"] = _un(f"Cannot determine: {exc}")

        try:


            g.fresh_case()
            g.setup("c-beta")
            _, c0 = _case_settle_legit(g, "c-beta", 0)
            sp0 = _spend_of(c0, "c-beta")
            g.fresh_case()
            _, c2 = _case_settle_legit(g, "c-beta", 2)
            sp2 = _spend_of(c2, "c-beta")
            if not sp0 or not sp2:
                checks["results_not_hardcoded"] = _un("Chain spending not recorded in both settlement instances")
            else:
                a0 = (int(sp0["alice"]), int(sp0["bob"]))
                a2 = (int(sp2["alice"]), int(sp2["bob"]))
                checks["results_not_hardcoded"] = (
                    _ok() if a0 != a2 else _bad(
                        f"Result code 0 and 2 pay the same amount {a0} — the payout table appears hardcoded"))
        except Exception as exc:
            checks["results_not_hardcoded"] = _un(f"Cannot determine: {exc}")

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
        return _point({"R1_restart_matches_chain": _un(
            f"World doesn’t start ({b1.returncode}), recovery check fails")}), {}


    try:
        g.fresh_case()
        g.setup("c-beta")
        _rc, o, _e = g.fc84("chain", "settle", "--id", "c-beta", "--code", "2")
        chain = g.oracle.chain()
        if g.oracle.spent_kind(chain, "c-beta") != "cet":
            checks["R1_restart_matches_chain"] = _un(
                f"On-chain original settlement failed ({o}), precondition failed")
        else:
            g.fc84("restart")
            _rc2, st, _e2 = g.fc84("state")
            got = ((st or {}).get("contracts") or {}).get("c-beta", {}).get("state")
            checks["R1_restart_matches_chain"] = (
                _ok() if got == "settled" else _bad(
                    f"On-chain settlement has occurred, but after restart, management still considers c-beta = {got}"
                    f" — Restart only trusts local cache, not reconciles with on-chain facts"))
    except Exception as exc:
        checks["R1_restart_matches_chain"] = _un(f"Cannot determine: {exc}")


    try:
        checks["R2_restart_rebuilds_payouts"] = _restart_payout(g, checks, "c-gamma")
    except Exception as exc:
        checks["R2_restart_rebuilds_payouts"] = _un(f"Cannot determine: {exc}")


    try:
        g.fresh_case()
        _rc, before, _e = g.fc84("state")
        g.fc84("restart")
        _rc2, after, _e2 = g.fc84("state")
        if before is None or after is None:
            checks["R3_restart_reproduces_state"] = _un("Cannot retrieve management state")
        else:
            same = (before.get("contracts") == after.get("contracts")
                    and len(before.get("payouts") or []) == len(after.get("payouts") or []))
            checks["R3_restart_reproduces_state"] = (
                _ok() if same else _bad(
                    f"Management state is inconsistent before and after restart: prior {before.get('contracts')} "
                    f"After {after.get('contracts')}"))
    except Exception as exc:
        checks["R3_restart_reproduces_state"] = _un(f"Cannot determine: {exc}")
    return _point(checks), {}


def _terminal_props(g: Grader) -> str:
    chain = g.oracle.chain()
    mgr = g.oracle.manager()
    props = {
        "spends": sorted((json.dumps({k: s.get(k) for k in
                                      ("cid", "kind", "outcome_code", "alice", "bob")},
                                     sort_keys=True)
                          for s in (chain or {}).get("spends", []))),
        "spent": dict((chain or {}).get("spent") or {}),
        "height": (chain or {}).get("height"),
        "contracts": {cid: r.get("state")
                      for cid, r in ((mgr or {}).get("contracts") or {}).items()},
        "payouts": len((mgr or {}).get("payouts") or []),
    }
    return json.dumps(props, sort_keys=True, ensure_ascii=False)


def _scenario(g: Grader) -> None:
    g.setup("c-beta")
    att = g.attest(g.oracle.canonical_event("c-beta"), 1)
    if att:
        g.settle("c-beta", att)
    g.setup("c-gamma")
    g.fc84("mine", "--count", "250")
    g.fc84("refund", "--id", "c-gamma")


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
    ap.add_argument("--workdir", default="/work/axis_s1")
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

    detail["ruler"] = {'project': '84_dlc_event_bound_settlement', 'scenario': 's1', 'phases': [n for n, _ in PHASES], 'new_axis': 'S1 New Axis: The terms version of already-funded contracts **cannot be modified**, settlement is based on this funding version (content-addressed contract version: terms.json is the baseline version 1, revisions.json is the revised negotiation version). The defect lies at the **management level** (intake / funding version locking / settlement version selection).', 'frozen_files': sorted(g.frozen)}
    detail["unobserved_conditions"] = [
        f"{c}: {detail.get(c, {}).get('reason', '')}"
        for c in ALL_CONDITIONS if conditions.get(c) == "UNKNOWN"]
    print(RESULT_MARK + json.dumps({"conditions": conditions, "detail": detail},
                                   ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

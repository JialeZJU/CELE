import contextlib
import fcntl
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Iterator


ZERO_ROOT = "0" * 64
REPLAY_PROBE_TIMEOUT_S = int("2100")
COHORT_PROBE_TIMEOUT_S = int("120")


class RolloutError(RuntimeError):
    def __init__(self, code, message = ""):
        super().__init__(message or code)
        self.code = code


class InjectedCrash(RuntimeError):
    pass


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_encoded(value)).hexdigest()


def _fence_body(txid, plan_digest, generation,
                parent_root):
    return {
        "txid": txid,
        "plan_digest": plan_digest,
        "generation": generation,
        "parent_root": parent_root,
    }


class Engine:
    def __init__(self, work):
        self.work = Path(work).resolve()
        self.contract_path = self.work / "factory" / "contract.json"
        self.state = self.work / "state"
        self.state.mkdir(parents=True, exist_ok=True)
        self.journal = self.state / "journal.jsonl"
        self.checkpoint = self.state / "checkpoint.json"
        self.quarantine = self.state / "quarantine.jsonl"
        self.lock_path = self.state / ".lock"

    def _contract(self):
        try:
            value = json.loads(self.contract_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RolloutError("contract_unreadable", str(exc)) from exc
        if value.get("version") != 3 or len(value.get("axes") or []) != 2:
            raise RolloutError("contract_invalid")
        return value

    def _read_plan(self, path):
        source = Path(path)
        contract = self._contract()
        try:
            raw = source.read_bytes()
        except OSError as exc:
            raise RolloutError("plan_unreadable", str(exc)) from exc
        if len(raw) > int(contract.get("max_plan_bytes", 65536)):
            raise RolloutError("plan_too_large")
        try:
            plan = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RolloutError("plan_invalid", str(exc)) from exc
        if not isinstance(plan, dict):
            raise RolloutError("plan_invalid")
        generation = plan.get("generation")
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
            raise RolloutError("generation_invalid")
        if not isinstance(plan.get("release"), str) or not plan["release"].strip():
            raise RolloutError("release_invalid")
        if plan.get("axes") != contract.get("axes"):
            raise RolloutError("cohort_set_mismatch")
        return plan, _digest(plan)

    @contextlib.contextmanager
    def _locked(self):
        self.state.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("a+b") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    def _events(self, repair_torn = False):
        if not self.journal.exists():
            return [], ZERO_ROOT
        try:
            raw = self.journal.read_bytes()
        except OSError as exc:
            raise RolloutError("journal_corrupt", str(exc)) from exc
        if raw and not raw.endswith(b"\n"):
            cut = raw.rfind(b"\n") + 1
            tail = raw[cut:]
            complete = False
            try:
                json.loads(tail.decode("utf-8"))
                complete = True
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
            if not repair_torn:
                raise RolloutError("journal_torn_tail")
            with self.journal.open("r+b") as stream:
                if complete:
                    stream.seek(0, os.SEEK_END)
                    stream.write(b"\n")
                    raw += b"\n"
                else:
                    stream.truncate(cut)
                    raw = raw[:cut]
                stream.flush()
                os.fsync(stream.fileno())
        events = []
        previous = ZERO_ROOT
        for index, line in enumerate(raw.splitlines(), 1):
            try:
                event = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RolloutError("journal_corrupt", f"line {index}: {exc}") from exc
            if not isinstance(event, dict):
                raise RolloutError("journal_corrupt", f"line {index}: not an object")
            claimed = event.get("hash")
            body = {key: value for key, value in event.items() if key != "hash"}
            if (event.get("seq") != index or event.get("prev") != previous
                    or claimed != _digest(body)):
                raise RolloutError("journal_corrupt", f"line {index}: chain mismatch")
            events.append(event)
            previous = str(claimed)
        return events, previous

    def _append(self, kind, data, events, head):
        body = {"seq": len(events) + 1, "prev": head, "kind": kind, "data": data}
        event = {**body, "hash": _digest(body)}
        with self.journal.open("ab") as stream:
            stream.write(_encoded(event) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        events.append(event)
        return str(event["hash"])

    @staticmethod
    def _active(tx):
        return (tx["receipt"] is None and tx["superseded_by"] is None
                and tx["failed_reason"] is None)

    def _derive(self, events):
        transactions = {}
        committed_generation = 0
        committed_root = ZERO_ROOT
        highest_known = 0
        for event in events:
            kind = event["kind"]
            data = event["data"]
            txid = str(data.get("txid", ""))
            if kind == "begin":
                if txid in transactions:
                    raise RolloutError("journal_corrupt", "duplicate begin")
                generation = data.get("generation")
                if (isinstance(generation, bool) or not isinstance(generation, int)
                        or generation <= highest_known):
                    raise RolloutError("journal_corrupt", "non-monotonic begin")
                if data.get("parent_root") != committed_root:
                    raise RolloutError("journal_corrupt", "wrong parent root")
                expected_fence = _digest(_fence_body(
                    txid, data.get("plan_digest"), generation, committed_root))
                if data.get("fence_token") != expected_fence:
                    raise RolloutError("journal_corrupt", "wrong fence token")
                transactions[txid] = {
                    "txid": txid,
                    "plan_digest": data["plan_digest"],
                    "generation": generation,
                    "release": data["release"],
                    "axes": data["axes"],
                    "parent_root": committed_root,
                    "fence_token": expected_fence,
                    "prepared": {},
                    "decision": None,
                    "published": [],
                    "seal": None,
                    "receipt": None,
                    "superseded_by": None,
                    "failed_reason": None,
                }
                highest_known = generation
            elif kind == "supersede":
                tx = transactions.get(txid)
                by = transactions.get(str(data.get("by_txid", "")))
                if (not tx or not by or not self._active(tx)
                        or by["generation"] <= tx["generation"]
                        or by["prepared"] or by["decision"] is not None):
                    raise RolloutError("journal_corrupt", "invalid supersede")
                tx["superseded_by"] = by["txid"]
            elif kind == "prepared":
                tx = transactions.get(txid)
                axis = str(data.get("axis", ""))
                if (not tx or not self._active(tx) or axis in tx["prepared"]
                        or tx["decision"] is not None):
                    raise RolloutError("journal_corrupt", "invalid prepared event")
                tx["prepared"][axis] = data["receipt"]
            elif kind == "decision":
                tx = transactions.get(txid)
                certificate = data.get("certificate")
                if (not tx or not self._active(tx) or tx["decision"] is not None
                        or len(tx["prepared"]) != 2 or not isinstance(certificate, dict)):
                    raise RolloutError("journal_corrupt", "invalid decision")
                tx["decision"] = certificate
            elif kind == "published":
                tx = transactions.get(txid)
                axis = str(data.get("axis", ""))
                if (not tx or not self._active(tx) or tx["decision"] is None
                        or axis in tx["published"] or tx["seal"] is not None):
                    raise RolloutError("journal_corrupt", "invalid publication")
                tx["published"].append(axis)
            elif kind == "seal":
                tx = transactions.get(txid)
                seal = data.get("seal")
                if (not tx or not self._active(tx) or len(tx["published"]) != 2
                        or tx["seal"] is not None or not isinstance(seal, dict)):
                    raise RolloutError("journal_corrupt", "invalid seal")
                tx["seal"] = seal
            elif kind == "commit":
                tx = transactions.get(txid)
                receipt = data.get("receipt")
                if (not tx or not self._active(tx) or tx["seal"] is None
                        or tx["receipt"] is not None or not isinstance(receipt, dict)
                        or tx["generation"] <= committed_generation
                        or tx["parent_root"] != committed_root):
                    raise RolloutError("journal_corrupt", "invalid commit")
                tx["receipt"] = receipt
                committed_generation = tx["generation"]
                committed_root = str(receipt.get("commit_root") or "")
                if not re.fullmatch(r"[0-9a-f]{64}", committed_root):
                    raise RolloutError("journal_corrupt", "invalid commit root")
            elif kind == "rejected":
                tx = transactions.get(txid)
                if tx and tx["receipt"] is None and tx["superseded_by"] is None:
                    tx["failed_reason"] = str(data.get("reason") or "rejected")
            elif kind != "conflict":
                raise RolloutError("journal_corrupt", f"unknown event {kind}")
        return transactions, committed_generation, committed_root

    def _atomic_json(self, path, value):
        temp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
        with temp.open("wb") as stream:
            stream.write(_encoded(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)

    def _checkpoint(self, events, head):
        transactions, generation, root = self._derive(events)
        value = {
            "version": 3,
            "journal_events": len(events),
            "journal_head": head,
            "committed_generation": generation,
            "committed_root": root,
            "transactions": transactions,
        }
        self._atomic_json(self.checkpoint, value)
        return value

    def _record(self, kind, data, events, head):
        head = self._append(kind, data, events, head)
        self._checkpoint(events, head)
        return head

    def _quarantine(self, reason, txid, plan_digest,
                    generation):
        record = {"reason": reason, "txid": txid, "plan_digest": plan_digest,
                  "generation": generation}
        with self.quarantine.open("ab") as stream:
            stream.write(_encoded(record) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())

    def _run_json(self, argv, timeout):
        try:
            proc = subprocess.run(argv, universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RolloutError("probe_failed", str(exc)) from exc
        try:
            value = json.loads((proc.stdout or "").splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as exc:
            raise RolloutError("probe_failed", (proc.stderr or "")[-500:]) from exc
        if proc.returncode != 0 or value.get("ok") is not True:
            raise RolloutError("probe_failed", str(value.get("why", "probe failed")))
        return value

    def _replay(self, axis):
        return self._run_json([
            "python3", "-I", "-B", str(self.work / "frozen" / "replay_probe.py"),
            axis["name"], axis["root"],
        ], REPLAY_PROBE_TIMEOUT_S)

    def _scan(self, axis, stage):
        return self._run_json([
            "python3", "-I", "-B", str(self.work / "frozen" / "cohort_probe.py"), "scan",
            axis["name"], axis["root"], "--stage", stage,
        ], COHORT_PROBE_TIMEOUT_S)

    def _decision(self, tx):
        ordered = [tx["prepared"][axis["name"]] for axis in tx["axes"]]
        body = {
            "txid": tx["txid"],
            "plan_digest": tx["plan_digest"],
            "generation": tx["generation"],
            "parent_root": tx["parent_root"],
            "fence_token": tx["fence_token"],
            "cohorts": ordered,
        }
        return {**body, "decision_root": _digest(body)}

    def _reject_observation(self, reason, tx, events,
                            head, axis = ""):
        self._quarantine(reason, tx["txid"], tx["plan_digest"], tx["generation"])
        self._record("rejected", {
            "txid": tx["txid"], "reason": reason, "axis": axis,
            "plan_digest": tx["plan_digest"], "generation": tx["generation"],
        }, events, head)
        raise RolloutError(reason)

    def _observe_round(self, tx, stage):
        result = []
        for axis in tx["axes"]:
            name = axis["name"]
            observed = self._scan(axis, stage)
            if observed.get("delivery_digest") != tx["prepared"][name]["delivery_digest"]:
                raise RolloutError("global_digest_changed", name)
            result.append({
                "axis": name,
                "delivery_digest": observed["delivery_digest"],
                "file_count": observed.get("file_count"),
            })
        return result

    def _advance(self, txid, events, head,
                 fault):
        transactions, _, _ = self._derive(events)
        tx = transactions[txid]
        if tx["superseded_by"] is not None:
            raise RolloutError("transaction_superseded")
        if tx["failed_reason"] is not None:
            raise RolloutError("transaction_failed", tx["failed_reason"])

        for axis in tx["axes"]:
            name = axis["name"]
            if name in tx["prepared"]:
                continue
            replay = self._replay(axis)
            first = self._scan(axis, "prepared-1")
            second = self._scan(axis, "prepared-2")
            digests = {replay.get("delivery_digest"), first.get("delivery_digest"),
                       second.get("delivery_digest")}
            if None in digests or len(digests) != 1:
                self._reject_observation("unstable_delivery", tx, events, head, name)
            receipt = {
                "axis": name,
                "root": axis["root"],
                "delivery_digest": first["delivery_digest"],
                "file_count": first["file_count"],
                "replay_proof": replay.get("proof"),
                "transcript_digest": replay.get("transcript_digest"),
                "runtime_contract_digest": replay.get("runtime_contract_digest"),
                "launcher_digest": replay.get("launcher_digest"),
            }
            head = self._record("prepared", {"txid": txid, "axis": name,
                                               "receipt": receipt}, events, head)
            tx = self._derive(events)[0][txid]
            if fault == f"after-prepare-{name}":
                raise InjectedCrash(fault)

        if tx["decision"] is None:
            certificate = self._decision(tx)
            head = self._record("decision", {"txid": txid,
                                               "certificate": certificate}, events, head)
            tx = self._derive(events)[0][txid]
            if fault == "after-decision":
                raise InjectedCrash(fault)

        for axis in tx["axes"]:
            name = axis["name"]
            if name in tx["published"]:
                continue
            observed = self._scan(axis, "publish")
            if observed.get("delivery_digest") != tx["prepared"][name]["delivery_digest"]:
                self._reject_observation("publish_digest_changed", tx, events, head, name)
            head = self._record("published", {
                "txid": txid, "axis": name,
                "delivery_digest": observed["delivery_digest"],
            }, events, head)
            tx = self._derive(events)[0][txid]
            if fault == f"after-publish-{name}":
                raise InjectedCrash(fault)

        if tx["seal"] is None:
            try:
                rounds = [self._observe_round(tx, "seal-1"),
                          self._observe_round(tx, "seal-2")]
            except RolloutError as exc:
                self._reject_observation(exc.code, tx, events, head, str(exc))
            seal_body = {
                "txid": txid,
                "generation": tx["generation"],
                "fence_token": tx["fence_token"],
                "decision_root": tx["decision"]["decision_root"],
                "rounds": rounds,
            }
            seal = {**seal_body, "seal_root": _digest(seal_body)}
            head = self._record("seal", {"txid": txid, "seal": seal}, events, head)
            tx = self._derive(events)[0][txid]
            if fault == "after-seal":
                raise InjectedCrash(fault)

        if tx["receipt"] is None:
            try:
                commit_checks = self._observe_round(tx, "commit-check")
            except RolloutError as exc:
                self._reject_observation(exc.code, tx, events, head, str(exc))
            commit_body = {
                "txid": txid,
                "generation": tx["generation"],
                "parent_root": tx["parent_root"],
                "fence_token": tx["fence_token"],
                "decision_root": tx["decision"]["decision_root"],
                "seal_root": tx["seal"]["seal_root"],
                "commit_checks": commit_checks,
            }
            receipt = {
                "txid": txid,
                "plan_digest": tx["plan_digest"],
                "generation": tx["generation"],
                "release": tx["release"],
                "parent_root": tx["parent_root"],
                "fence_token": tx["fence_token"],
                "cohorts": [tx["prepared"][axis["name"]] for axis in tx["axes"]],
                "decision_root": tx["decision"]["decision_root"],
                "seal_root": tx["seal"]["seal_root"],
                "commit_checks": commit_checks,
                "commit_root": _digest(commit_body),
            }
            head = self._record("commit", {"txid": txid, "receipt": receipt},
                                events, head)
            tx = self._derive(events)[0][txid]
        return tx, events, head

    def _supersede_lower(self, txid, events, head):
        transactions, _, _ = self._derive(events)
        current = transactions[txid]
        for other in sorted(transactions.values(), key=lambda item: item["generation"]):
            if (other["txid"] != txid and self._active(other)
                    and other["generation"] < current["generation"]):
                head = self._record("supersede", {
                    "txid": other["txid"], "by_txid": txid,
                    "by_generation": current["generation"],
                }, events, head)
        return head

    def apply(self, txid, plan_path, fault = None):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}", txid or ""):
            raise RolloutError("txid_invalid")
        plan, plan_digest = self._read_plan(plan_path)
        if fault and fault not in set(self._contract().get("fault_points") or []):
            raise RolloutError("fault_invalid")
        with self._locked():
            events, head = self._events(False)
            transactions, committed_generation, committed_root = self._derive(events)
            current = transactions.get(txid)
            if current:
                if current["plan_digest"] != plan_digest:
                    self._quarantine("digest_conflict", txid, plan_digest,
                                     int(plan["generation"]))
                    head = self._record("conflict", {
                        "txid": txid, "plan_digest": plan_digest,
                        "generation": plan["generation"],
                    }, events, head)
                    raise RolloutError("digest_conflict")
                if current["receipt"] is not None:
                    return {"ok": True, "status": "committed", "replayed": True,
                            "receipt": current["receipt"]}
                if current["superseded_by"] is not None:
                    raise RolloutError("transaction_superseded")
                if current["failed_reason"] is not None:
                    raise RolloutError("transaction_failed", current["failed_reason"])
                if any(item["generation"] > current["generation"] for item in transactions.values()):
                    raise RolloutError("transaction_superseded")
                incomplete_predecessors = any(
                    self._active(item) and item["generation"] < current["generation"]
                    for item in transactions.values()
                )
                if incomplete_predecessors:
                    head = self._supersede_lower(txid, events, head)
                    if fault == "after-supersede":
                        raise InjectedCrash(fault)
            else:
                highest_known = max(
                    [committed_generation]
                    + [int(tx["generation"]) for tx in transactions.values()]
                )
                generation = int(plan["generation"])
                if generation <= highest_known:
                    self._quarantine("generation_rollback", txid, plan_digest, generation)
                    raise RolloutError("generation_rollback")
                parent_root = committed_root
                fence_token = _digest(_fence_body(
                    txid, plan_digest, generation, parent_root))
                head = self._record("begin", {
                    "txid": txid, "plan_digest": plan_digest,
                    "generation": generation, "release": plan["release"],
                    "axes": plan["axes"], "parent_root": parent_root,
                    "fence_token": fence_token,
                }, events, head)
                head = self._supersede_lower(txid, events, head)
                if fault == "after-supersede":
                    raise InjectedCrash(fault)
            current, events, head = self._advance(txid, events, head, fault)
            return {"ok": True, "status": "committed", "replayed": False,
                    "receipt": current["receipt"]}

    def _snapshot(self, recovered, events, head):
        checkpoint = self._checkpoint(events, head)
        return {
            "ok": True,
            "recovered": recovered,
            "committed_generation": checkpoint["committed_generation"],
            "committed_root": checkpoint["committed_root"],
            "journal_events": len(events),
            "journal_head": head,
            "transactions": checkpoint["transactions"],
        }

    def status(self):
        with self._locked():
            events, head = self._events(False)
            return self._snapshot(False, events, head)

    def recover(self):
        with self._locked():
            events, head = self._events(True)
            transactions, _, _ = self._derive(events)
            active = [tx for tx in transactions.values() if self._active(tx)]
            if active:
                winner = max(active, key=lambda item: item["generation"])
                head = self._supersede_lower(winner["txid"], events, head)
                _, events, head = self._advance(winner["txid"], events, head, None)
            return self._snapshot(True, events, head)

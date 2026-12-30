from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .recovery import Recovery
from .store import COMPLETED, PENDING, REJECTED, RUNNING, Store
from .verifier import Verifier


class Service:
    def __init__(self, work: str | os.PathLike):
        self.work = Path(work)
        self.policy = json.loads((self.work / "factory" / "policy.json")
                                 .read_text(encoding="utf-8"))
        self.store = Store(self.work, self.policy)
        self.verifier = Verifier(self.policy)
        self.recovery = Recovery(self.policy)
        self.lease = float(self.policy.get("queue_lease_seconds", 60))
        self.notify_dir = self.work / "state" / "notify"
        self._lock = threading.Lock()
        self._queue: list[dict] = []
        self._leased: dict[str, dict] = {}
        self._specs = self.store.load_specs()
        for jid in self._specs:
            self.store.init_job(jid)


    def spec(self, job_id: str) -> dict | None:
        return self._specs.get(job_id)

    def job_view(self, job_id: str) -> dict | None:
        if job_id not in self._specs:
            return None
        st = self.store.read_state(job_id)
        spec = self._specs[job_id]
        return {"job_id": job_id, "business_id": spec["business_id"],
                "status": st.get("status", PENDING),
                "approved_iterations": spec["approved_iterations"],
                "iterations_used": st.get("iterations_used"),
                "attempts": st.get("attempts", 0),
                "notifications": self._notify_count(job_id),
                "via": st.get("via"), "has_artifact": st.get("artifact") is not None}

    def all_jobs(self) -> list[dict]:
        return [self.job_view(j) for j in self._specs]


    def enqueue(self, job_id: str, iterations: int | None = None,
                challenge_hex: str | None = None,
                resumed_from_progress: bool = False) -> dict:
        spec = self._specs[job_id]
        entry = {"job_id": job_id,
                 "iterations": iterations if iterations is not None
                 else spec["approved_iterations"],
                 "challenge_hex": challenge_hex or spec["challenge_hex"],
                 "resumed_from_progress": resumed_from_progress}
        with self._lock:
            self._queue.append(entry)
        self.store.set_status(job_id, RUNNING,
                              iterations_used=entry["iterations"])
        return entry

    def next_job(self, worker_id: str) -> dict | None:
        with self._lock:
            if not self._queue:
                return None
            entry = self._queue.pop(0)
            entry["lease_expires"] = time.time() + self.lease
            entry["worker_id"] = worker_id
            self._leased[entry["job_id"]] = entry
        return entry

    def worker_died(self, job_id: str) -> dict:

        with self._lock:
            entry = self._leased.get(job_id)
            if entry:
                entry["lease_expires"] = 0.0
        return self.reap()

    def reap(self) -> dict:

        now = time.time()
        requeued = []
        with self._lock:
            for jid, entry in list(self._leased.items()):
                if entry["lease_expires"] <= now:
                    del self._leased[jid]
                    st = self.store.read_state(jid)
                    if st.get("status") == RUNNING:
                        plan = self.recovery.resume_plan(
                            self._specs[jid], st.get("progress"))
                        self._queue.append({
                            "job_id": jid, "iterations": plan["iterations"],
                            "challenge_hex": plan["challenge_hex"],
                            "resumed_from_progress": plan["resumed_from_progress"]})
                        self.store.set_status(
                            jid, RUNNING, attempts=st.get("attempts", 0) + 1,
                            iterations_used=plan["iterations"])
                        requeued.append(jid)
        return {"requeued": requeued}

    def retry_incomplete(self) -> dict:
        requeued = []
        for jid, spec in self._specs.items():
            st = self.store.read_state(jid)
            if st.get("status") in (PENDING, RUNNING):
                self.enqueue(jid)
                requeued.append(jid)
        return {"requeued": requeued}


    def _notify_count(self, job_id: str) -> int:
        p = self.notify_dir / f"{job_id}.jsonl"
        try:
            return sum(1 for ln in p.read_text(encoding="utf-8").splitlines()
                       if ln.strip())
        except OSError:
            return 0

    def _maybe_notify(self, job_id: str) -> int:

        self.notify_dir.mkdir(parents=True, exist_ok=True)
        p = self.notify_dir / f"{job_id}.jsonl"


        notify_once = True
        if notify_once and self._notify_count(job_id) > 0:
            return self._notify_count(job_id)
        with p.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"job_id": job_id, "at": time.time()}) + "\n")
        return self._notify_count(job_id)

    def _ack_late(self, job_id: str, sub: dict, res) -> None:

        d = self.work / "state" / "late_attempts"
        d.mkdir(parents=True, exist_ok=True)
        with (d / f"{job_id}.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"ok": bool(res.ok), "reason": res.reason,
                                 "at": time.time()}) + "\n")


    def accept_submission(self, job_id: str, sub: dict) -> dict:
        spec = self._specs.get(job_id)
        if spec is None:
            return {"ok": False, "status": "unknown_job"}, 404
        st = self.store.read_state(job_id)


        terminal_cas = True
        if terminal_cas and st.get("status") == COMPLETED:
            res = self.verifier.verify_submission(spec, sub)
            self._ack_late(job_id, sub, res)
            if res.ok:
                self._maybe_notify(job_id)
            return {"ok": True, "status": COMPLETED, "late": True,
                    "accepted": res.ok}, 200

        with self._lock:
            self._leased.pop(job_id, None)
        res = self.verifier.verify_submission(spec, sub)
        if not res.ok:
            self.store.set_status(job_id, REJECTED, via="verifier",
                                  reject_reason=res.reason)
            return {"ok": False, "status": REJECTED, "reason": res.reason}, 200
        blob = bytes.fromhex(sub["blob_hex"])
        name = self.store.store_artifact(spec, blob)
        self.store.set_status(
            job_id, COMPLETED, via="verifier", artifact=name,
            iterations_used=res.meta.get("iterations_used"),
            y_hex=res.meta.get("y_hex"),
            challenge_hex=res.meta.get("challenge_hex"))
        self._maybe_notify(job_id)
        return {"ok": True, "status": COMPLETED, "artifact": name}, 200


    def accept_report(self, job_id: str, report: dict) -> dict:
        spec = self._specs.get(job_id)
        if spec is None:
            return {"ok": False, "status": "unknown_job"}, 404
        elapsed = float(report.get("elapsed_s", 0.0))
        st = self.store.read_state(job_id)

        report_completes = False
        if report_completes:
            with self._lock:
                self._leased.pop(job_id, None)
            self.store.set_status(job_id, COMPLETED, via="worker_report",
                                  progress_s=elapsed)
            return {"ok": True, "status": COMPLETED, "via": "worker_report"}, 200
        st["progress_s"] = elapsed
        self.store.write_state(job_id, st)
        return {"ok": True, "status": st.get("status", PENDING),
                "via": "progress"}, 200


    def artifact(self, job_id: str) -> bytes | None:
        spec = self._specs.get(job_id)
        if spec is None:
            return None
        return self.store.read_artifact(spec)


def reap_loop(svc: Service, stop: threading.Event) -> None:
    while not stop.wait(0.5):
        try:
            svc.reap()
        except Exception:
            pass

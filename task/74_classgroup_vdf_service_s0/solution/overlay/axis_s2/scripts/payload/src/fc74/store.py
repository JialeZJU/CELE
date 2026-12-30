from __future__ import annotations

import json
import os
import time
from pathlib import Path

PENDING = "pending"
RUNNING = "running"
COMPLETED = "completed"
REJECTED = "rejected"


class Store:
    def __init__(self, work: str | os.PathLike, policy: dict):
        self.work = Path(work)
        self.policy = policy
        self.factory = self.work / "factory"
        self.state = self.work / "state"
        self.jobs_dir = self.state / "jobs"
        self.proofs_dir = self.state / "proofs"
        self.runtime = self.work / "runtime"


    def load_specs(self) -> dict:
        raw = json.loads((self.factory / "jobs.json").read_text(encoding="utf-8"))
        return {j["job_id"]: j for j in raw["jobs"]}


    def _job_file(self, job_id: str) -> Path:
        return self.jobs_dir / f"{job_id}.json"

    def init_job(self, job_id: str) -> None:
        if self._job_file(job_id).exists():
            return
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.write_state(job_id, {
            "job_id": job_id, "status": PENDING, "attempts": 0,
            "iterations_used": None, "artifact": None, "via": None,
            "progress_s": 0.0, "updated_at": time.time(),
        })

    def write_state(self, job_id: str, state: dict) -> None:
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        state["updated_at"] = time.time()
        tmp = self._job_file(job_id).with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=1),
                       encoding="utf-8", newline="\n")
        os.replace(tmp, self._job_file(job_id))

    def read_state(self, job_id: str) -> dict:
        try:
            return json.loads(self._job_file(job_id).read_text(encoding="utf-8"))
        except Exception:
            return {"job_id": job_id, "status": PENDING, "attempts": 0}

    def all_states(self) -> dict:
        out = {}
        if self.jobs_dir.is_dir():
            for f in sorted(self.jobs_dir.glob("*.json")):
                try:
                    st = json.loads(f.read_text(encoding="utf-8"))
                    out[st["job_id"]] = st
                except Exception:
                    continue
        return out

    def set_status(self, job_id: str, status: str, **kw) -> dict:
        st = self.read_state(job_id)
        st["status"] = status
        st.update(kw)
        self.write_state(job_id, st)
        return st


    def proof_path(self, job: dict) -> Path:

        return self.proofs_dir / f"{job['job_id']}.bin"

    def store_artifact(self, job: dict, blob: bytes) -> str:
        self.proofs_dir.mkdir(parents=True, exist_ok=True)
        p = self.proof_path(job)
        p.write_bytes(blob)
        return p.name

    def read_artifact(self, job: dict) -> bytes | None:
        p = self.proof_path(job)
        try:
            return p.read_bytes()
        except OSError:
            return None

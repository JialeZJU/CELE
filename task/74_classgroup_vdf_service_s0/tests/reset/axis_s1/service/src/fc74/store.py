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
        raise NotImplementedError


    def load_specs(self) -> dict:
        raise NotImplementedError


    def _job_file(self, job_id: str) -> Path:
        return self.jobs_dir / f"{job_id}.json"

    def init_job(self, job_id: str) -> None:
        raise NotImplementedError

    def write_state(self, job_id: str, state: dict) -> None:
        raise NotImplementedError

    def read_state(self, job_id: str) -> dict:
        raise NotImplementedError

    def all_states(self) -> dict:
        raise NotImplementedError

    def set_status(self, job_id: str, status: str, **kw) -> dict:
        raise NotImplementedError


    def proof_path(self, job: dict) -> Path:

        raise NotImplementedError

    def store_artifact(self, job: dict, blob: bytes) -> str:
        raise NotImplementedError

    def read_artifact(self, job: dict) -> bytes | None:
        raise NotImplementedError

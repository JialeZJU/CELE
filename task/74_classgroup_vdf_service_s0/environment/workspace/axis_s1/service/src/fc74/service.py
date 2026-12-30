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
        raise NotImplementedError


    def spec(self, job_id: str) -> dict | None:
        return self._specs.get(job_id)

    def job_view(self, job_id: str) -> dict | None:
        raise NotImplementedError

    def all_jobs(self) -> list[dict]:
        return [self.job_view(j) for j in self._specs]


    def enqueue(self, job_id: str, iterations: int | None = None,
                challenge_hex: str | None = None,
                resumed_from_progress: bool = False) -> dict:
        raise NotImplementedError

    def next_job(self, worker_id: str) -> dict | None:
        raise NotImplementedError

    def worker_died(self, job_id: str) -> dict:

        raise NotImplementedError

    def reap(self) -> dict:

        raise NotImplementedError

    def retry_incomplete(self) -> dict:
        raise NotImplementedError


    def _notify_count(self, job_id: str) -> int:
        raise NotImplementedError

    def _maybe_notify(self, job_id: str) -> int:

        raise NotImplementedError

    def _ack_late(self, job_id: str, sub: dict, res) -> None:

        raise NotImplementedError


    def accept_submission(self, job_id: str, sub: dict) -> dict:
        raise NotImplementedError


    def accept_report(self, job_id: str, report: dict) -> dict:
        raise NotImplementedError


    def artifact(self, job_id: str) -> bytes | None:
        raise NotImplementedError


def reap_loop(svc: Service, stop: threading.Event) -> None:
    raise NotImplementedError

from __future__ import annotations


class Recovery:
    def __init__(self, policy: dict):
        self.policy = policy

    def iterations_for_resume(self, job: dict) -> int:

        raise NotImplementedError

    def resume_plan(self, job: dict, progress: dict | None) -> dict:
        raise NotImplementedError

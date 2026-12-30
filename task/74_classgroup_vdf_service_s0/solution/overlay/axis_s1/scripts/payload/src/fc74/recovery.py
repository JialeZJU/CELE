from __future__ import annotations


class Recovery:
    def __init__(self, policy: dict):
        self.policy = policy

    def iterations_for_resume(self, job: dict) -> int:

        return int(job["approved_iterations"])

    def resume_plan(self, job: dict, progress: dict | None) -> dict:
        iters = self.iterations_for_resume(job)
        return {"job_id": job["job_id"], "iterations": iters,
                "challenge_hex": job["challenge_hex"],
                "resumed_from_progress": bool(progress)}

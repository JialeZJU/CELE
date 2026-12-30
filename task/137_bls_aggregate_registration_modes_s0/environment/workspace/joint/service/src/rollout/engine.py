import json
from pathlib import Path


class RolloutError(RuntimeError):
    def __init__(self, code, message = ""):
        super().__init__(message or code)
        self.code = code


class InjectedCrash(RuntimeError):
    pass


class Engine:
    def __init__(self, work):
        self.work = Path(work)
        self.state = self.work / "state"
        self.state.mkdir(parents=True, exist_ok=True)

    def _read_plan(self, path):
        return json.loads(Path(path).read_text(encoding="utf-8"))

    def apply(self, txid, plan_path, fault = None):


        raise NotImplementedError("rollout core placeholder")

    def status(self):
        raise NotImplementedError("rollout core placeholder")

    def recover(self):
        raise NotImplementedError("rollout core placeholder")

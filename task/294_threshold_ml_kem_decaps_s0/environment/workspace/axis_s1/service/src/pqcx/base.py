#!/usr/bin/env python3


from __future__ import annotations

import json
import os
from pathlib import Path

from frozen import fcledger


class InvalidEvent(Exception):
    pass


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def _canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


class Engine:


    def __init__(self, work, contract, world, params, scenario):
        self.work = Path(work)
        self.contract = contract
        self.world = world
        self.params = params
        self.scenario = scenario
        self.state = self.initial_state()
        self.committed_index = -1
        self.next_index = 0


    def initial_state(self) -> dict:
        return {}

    def validate(self, event: dict) -> None:
        pass

    def handle(self, event: dict) -> None:
        raise NotImplementedError

    def timeline_fields(self) -> dict:
        return {}


    def state_digest(self) -> str:
        import hashlib
        return hashlib.sha256(_canonical(self.state).encode("utf-8")).hexdigest()

    def apply(self, event: dict, index: int) -> None:
        self.validate(event)
        self.handle(event)
        self.next_index = int(index) + 1

    def snapshot(self) -> dict:
        return {
            "scenario": self.scenario,
            "committed_index": self.committed_index,
            "next_index": self.next_index,
            "state_digest": self.state_digest(),
            "state": self.state,
        }

    def persist(self) -> None:

        self.committed_index = self.next_index - 1
        _atomic_write(
            self.work / "state" / "engine" / f"{self.scenario}.json",
            json.dumps(self.snapshot(), ensure_ascii=False, sort_keys=True,
                       indent=1) + "\n")

    @classmethod
    def load(cls, work, contract, world, params, scenario):
        obj = cls(work, contract, world, params, scenario)
        path = Path(work) / "state" / "engine" / f"{scenario}.json"
        if not path.is_file():
            return obj
        raw = json.loads(path.read_text(encoding="utf-8"))
        obj.state = raw.get("state") or obj.initial_state()
        obj.committed_index = int(raw.get("committed_index", -1))
        obj.next_index = int(raw.get("next_index", 0))
        return obj


    def record_timeline(self, path: Path, index: int, event: dict) -> None:
        row = {"i": int(index), "type": event.get("type"),
               "state_digest": self.state_digest(),
               "committed_index": self.committed_index,
               "next_index": self.next_index}
        row.update(self.timeline_fields())
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def _ledger(work) -> fcledger.Ledger:
    return fcledger.Ledger(Path(work) / "state" / "ledger.jsonl")


def _run_dir(work, scenario) -> Path:
    return Path(work) / "state" / "run" / scenario


def _write_snapshot(work, scenario, engine) -> None:
    d = _run_dir(work, scenario)
    _atomic_write(d / "snapshot.json",
                  json.dumps(engine.snapshot(), ensure_ascii=False,
                             sort_keys=True, indent=1) + "\n")


def run_scenario(engine_cls, work, contract, world, params, scenario, events):
    engine = engine_cls(work, contract, world, params, scenario)
    d = _run_dir(work, scenario)
    d.mkdir(parents=True, exist_ok=True)
    timeline = d / "timeline.jsonl"
    if timeline.exists():
        timeline.unlink()
    ledger = _ledger(work)
    for i, event in enumerate(events):
        if event.get("type") == "crash":
            engine.persist()
            ledger.append("crash", i=int(i), next_index=int(engine.next_index))
            _write_snapshot(work, scenario, engine)
            return {"scenario": scenario, "crashed": True,
                    "crash_index": int(i), "next_index": int(engine.next_index)}
        ledger.append("apply", phase="run", i=int(i), type=event.get("type"))
        engine.apply(event, i)
        engine.record_timeline(timeline, i, event)
    engine.persist()
    _write_snapshot(work, scenario, engine)
    ledger.append("run_done", scenario=scenario, n=len(events))
    return {"scenario": scenario, "crashed": False, "n": len(events)}


def resume_scenario(engine_cls, work, contract, world, params, scenario, events):
    engine = engine_cls.load(work, contract, world, params, scenario)
    d = _run_dir(work, scenario)
    d.mkdir(parents=True, exist_ok=True)
    timeline = d / "timeline.jsonl"
    start = int(engine.next_index)
    ledger = _ledger(work)
    ledger.append("resume_start", scenario=scenario, start=start,
                  committed_index=int(engine.committed_index))
    for i in range(start, len(events)):
        event = events[i]
        if event.get("type") == "crash":
            continue
        ledger.append("apply", phase="resume", i=int(i), type=event.get("type"))
        engine.apply(event, i)
        engine.record_timeline(timeline, i, event)
    engine.persist()
    _write_snapshot(work, scenario, engine)
    ledger.append("resume_done", scenario=scenario)
    return {"scenario": scenario, "resumed": True, "start": start}

from __future__ import annotations

from .engine import Engine


def run_scenario(work, contract, world, params, scenario, events):
    from .base import run_scenario as _run
    return _run(Engine, work, contract, world, params, scenario, events)


def resume_scenario(work, contract, world, params, scenario, events):
    from .base import resume_scenario as _resume
    return _resume(Engine, work, contract, world, params, scenario, events)

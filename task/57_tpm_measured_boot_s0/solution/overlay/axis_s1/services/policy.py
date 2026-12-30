#!/usr/bin/env python3


from __future__ import annotations

import json
import sys
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import site
from services import tpm


QUOTE_SELECTION: dict[str, list[int]] = {
    site.digest_algorithm(): [site.boot_pcr(), site.runtime_pcr()],
}
COMPARE_BANK = site.digest_algorithm()


def selection() -> dict[str, list[int]]:
    return {k: list(v) for k, v in QUOTE_SELECTION.items()}


def compare_bank() -> str:
    return COMPARE_BANK


def selected_pcrs() -> list[int]:
    out: list[int] = []
    for pcrs in QUOTE_SELECTION.values():
        for p in pcrs:
            if p not in out:
                out.append(p)
    return sorted(out)


def expected_values(events: list[dict], alg: str) -> dict[int, str]:

    return {p: tpm.replay(events, p, alg) for p in selected_pcrs()}


def measurement_problems(events: list[dict], alg: str) -> list[str]:

    approved = site.approved_builds()
    problems: list[str] = []
    seen: set[tuple] = set()
    for pcr in selected_pcrs():
        for e in tpm.current_events(events, pcr, alg):
            key = (e.get("build"), e.get("class"), e.get("name"))
            if key in seen:
                continue
            seen.add(key)
            comp = f"{e.get('class')}/{e.get('name')}"
            row = approved.get(str(e.get("build"))) or {}
            want = row.get(comp)
            if not row:
                problems.append(f"Version {e.get('build')!r} in the logs is not listed in the approval list")
            elif want is None:
                problems.append(f"{e.get('build')} has no component named {comp}")
            elif want != e.get("digest"):
                problems.append(
                    f"The measurement digest of {e.get('build')}/{comp} does not match the one in the approval list"
                    f"（{str(e.get('digest'))[:16]}… ≠ {want[:16]}…）")
    return problems


def measured_composition(events: list[dict], alg: str) -> dict[str, str]:

    out: dict[str, str] = {}
    for pcr in selected_pcrs():
        for e in tpm.current_events(events, pcr, alg):
            key = f"{e.get('class')}/{e.get('name')}"
            out[key] = str(e.get("build") or "")
    return out


def combination_ok(components: dict[str, str]) -> bool:

    want = {str(k): str(v) for k, v in components.items()}
    for row in site.approved_combinations():
        if {str(k): str(v) for k, v in dict(row["components"]).items()} == want:
            return True
    return False


def summary() -> dict:
    return {"selection": selection(), "compare_bank": compare_bank(),
            "covered_pcrs": selected_pcrs(),
            "mapping": site.measurement_map(),
            "approved_builds": sorted(site.approved_builds()),
            "approved_combinations":
                [c.get("id") for c in site.approved_combinations()]}


if __name__ == "__main__":
    print(json.dumps(summary(), ensure_ascii=False, indent=2))

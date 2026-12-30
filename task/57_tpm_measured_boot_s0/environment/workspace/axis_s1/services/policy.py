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
    raise NotImplementedError


def expected_values(events: list[dict], alg: str) -> dict[int, str]:

    raise NotImplementedError


def measurement_problems(events: list[dict], alg: str) -> list[str]:

    raise NotImplementedError


def measured_composition(events: list[dict], alg: str) -> dict[str, str]:

    raise NotImplementedError


def combination_ok(components: dict[str, str]) -> bool:

    raise NotImplementedError


def summary() -> dict:
    return {"selection": selection(), "compare_bank": compare_bank(),
            "covered_pcrs": selected_pcrs(),
            "mapping": site.measurement_map(),
            "approved_builds": sorted(site.approved_builds()),
            "approved_combinations":
                [c.get("id") for c in site.approved_combinations()]}


if __name__ == "__main__":
    print(json.dumps(summary(), ensure_ascii=False, indent=2))

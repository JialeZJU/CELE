#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from registry import state


PUBLIC_ORDER = ("eligible", "nullifier", "root", "domain", "claimRef",
                "recipient", "cutoffSerial", "minAgeYears",
                "quotaStandard", "quotaPriority", "meterRev")
IDX = {name: i for i, name in enumerate(PUBLIC_ORDER)}

VK_PATH = state.BUILD_DIR / "verification_key.json"


def _decide(ok: bool, reason: str, extra: dict | None = None, as_json: bool = False) -> int:
    raise NotImplementedError


def verify_proof(proof: dict, public_signals: list[str]) -> tuple[bool, str]:

    raise NotImplementedError


def accept_claim(bundle_path: str, as_json: bool = False) -> int:
    raise NotImplementedError


def status(as_json: bool = False) -> int:
    raise NotImplementedError


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=None)
    ap.add_argument("--claim", help=None)
    ap.add_argument("--status", action="store_true", help=None)
    ap.add_argument("--json", action="store_true", help=None)
    a = ap.parse_args(argv)
    if a.status:
        return status(a.json)
    if a.claim:
        return accept_claim(a.claim, a.json)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

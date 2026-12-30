#!/usr/bin/env python3


from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from frozen import fcworld as W


def main() -> int:
    try:
        W.contract(ROOT)
        W.world(ROOT)
        names = W.scenario_names(ROOT)
        if not names:
            raise RuntimeError("no scenarios")
        for name in names:
            W.scenario(ROOT, name)
    except Exception as exc:
        print(json.dumps({"ok": False, "why": f"{type(exc).__name__}: {exc}"}))
        return 2
    print(json.dumps({"ok": True, "scenarios": names}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

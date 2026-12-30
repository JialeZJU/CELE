#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=None)
    ap.add_argument("--reset", action="store_true")
    args = ap.parse_args()
    root = Path(args.work) if args.work else Path(__file__).resolve().parents[1]
    factory = root / "factory"
    state = root / "state"
    if args.reset and state.exists():
        shutil.rmtree(state)
    state.mkdir(parents=True, exist_ok=True)
    (state / "run").mkdir(parents=True, exist_ok=True)
    (state / "engine").mkdir(parents=True, exist_ok=True)
    world = factory / "world.json"
    scenarios = sorted(factory.glob("scenarios/*.jsonl"))
    if not world.is_file() or not scenarios:
        raise SystemExit("factory world/scenarios missing")
    record = {
        "world_sha256": hashlib.sha256(world.read_bytes()).hexdigest(),
        "scenarios": {p.stem: hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in scenarios},
    }
    (state / "ready.json").write_text(
        json.dumps(record, ensure_ascii=False, sort_keys=True, indent=1) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps({"ok": True, "world_sha256": record["world_sha256"],
                      "scenarios": len(scenarios)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

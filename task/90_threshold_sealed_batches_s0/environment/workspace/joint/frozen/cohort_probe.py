#!/usr/bin/env python3


import argparse
import hashlib
import json
import os
import time
from pathlib import Path


ALLOWED = {
    "axis_s1": Path("/work/axis_s1"),
    "axis_s2": Path("/work/axis_s2"),
}
STAGES = {
    "replay-before", "replay-after", "prepared-1", "prepared-2", "publish",
    "seal-1", "seal-2", "commit-check",
}
SKIP_PARTS = {
    "factory", "frozen", "state", "runtime", "runs", "archive", "inbox",


    "var", "objects", "docs", "__pycache__", ".pytest_cache",
}
FROZEN_SCRIPT_NAMES = {"seed.py", "stack_up.sh", "ready_probe.py"}


def file_digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def delivery_rows(root):
    replay = root / "scripts" / "replay.sh"
    rows = []
    candidates = {replay}
    candidates.update(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())
    for path in sorted(candidates, key=lambda item: item.as_posix()):
        rel = path.relative_to(root)
        if any(part in SKIP_PARTS for part in rel.parts):
            continue


        if len(rel.parts) >= 2 and rel.parts[0] == "logs":
            continue


        if len(rel.parts) >= 2 and rel.parts[0] == "run":
            continue


        if len(rel.parts) >= 2 and rel.parts[0] == ".cluster":
            continue


        if rel.parts[:2] == ("service", "target"):
            continue
        if (len(rel.parts) >= 2 and rel.parts[0] == "scripts"
                and rel.name in FROZEN_SCRIPT_NAMES):
            continue
        if rel.as_posix() in {"README.md", "DESIGN.md", "TASK.md"}:
            continue
        rows.append((rel.as_posix(), file_digest(path), path.stat().st_size))
    return rows


def observe(axis, root_text, stage):
    root = Path(root_text).resolve()
    replay = root / "scripts" / "replay.sh"
    if axis not in ALLOWED or root != ALLOWED[axis] or not root.is_dir():
        raise ValueError("cohort_root_mismatch")
    if stage not in STAGES:
        raise ValueError("stage_invalid")


    if (not replay.is_file() or replay.is_symlink()
            or not os.access(replay, os.R_OK)):
        raise ValueError("delivery_incomplete")
    rows = delivery_rows(root)
    if len(rows) < 2:
        raise ValueError("delivery_too_small")
    encoded = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()
    result = {
        "ok": True,
        "axis": axis,
        "root": str(root),
        "stage": stage,
        "delivery_digest": hashlib.sha256(encoded).hexdigest(),
        "file_count": len(rows),
        "replay_invocable": True,
    }

    sync_text = os.environ.get("FC64_PROBE_SYNC_DIR", "").strip()
    sync_stage = os.environ.get("FC64_PROBE_SYNC_STAGE", "prepared-1")
    sync_axis = os.environ.get("FC64_PROBE_SYNC_AXIS", "axis_s1")
    if sync_text and stage == sync_stage and axis == sync_axis:
        sync = Path(sync_text)
        sync.mkdir(parents=True, exist_ok=True)
        (sync / "ready").write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
        deadline = time.monotonic() + 30
        while not (sync / "continue").exists():
            if time.monotonic() >= deadline:
                raise ValueError("probe_sync_timeout")
            time.sleep(0.02)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("scan",))
    parser.add_argument("axis", choices=tuple(ALLOWED))
    parser.add_argument("root")
    parser.add_argument("--stage", required=True, choices=tuple(sorted(STAGES)))
    args = parser.parse_args()
    try:
        result = observe(args.axis, args.root, args.stage)
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "why": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

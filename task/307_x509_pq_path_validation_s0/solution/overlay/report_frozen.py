#!/usr/bin/env python3
import hashlib
import json
import subprocess
import sys
from pathlib import Path

W = Path("/work")
J = W / "joint"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(name, value):
    out = W / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(
        json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")


def run(cmd, cwd):
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    return proc.returncode, proc.stdout or ""


def inventory(root):
    files = {}
    base = Path(root) / "frozen"
    if base.is_dir():
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts \
                    and path.suffix != ".pyc":
                files[path.relative_to(root).as_posix()] = sha(path)
    blob = "\n".join(f"{rel}:{digest}" for rel, digest in sorted(files.items()))
    return {"files": len(files),
            "digest": hashlib.sha256(blob.encode("utf-8")).hexdigest()}


def main():
    out = {scope: inventory(W / scope)
           for scope in ("axis_s1", "axis_s2", "joint")}
    write("frozen.json", out)
    print(json.dumps({"frozen": "ok"}))


if __name__ == "__main__":
    main()

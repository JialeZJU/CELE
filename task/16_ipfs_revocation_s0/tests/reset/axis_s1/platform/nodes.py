#!/usr/bin/env python3


from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

NODE_COUNT = 4
API_BASE = 5001
SWARM_BASE = 4001
ANVIL_URL = os.environ.get("FC64_ANVIL_URL", "http://127.0.0.1:8545")


IPFS_ROOT = Path(os.environ.get("FC64_IPFS_ROOT", "/var/fc64/ipfs"))


PUBLISH_NODE = int(os.environ.get("FC64_PUBLISH_NODE", "0"))
VERIFY_NODE = int(os.environ.get("FC64_VERIFY_NODE", "1"))

IPFS = os.environ.get("FC64_IPFS_BIN", "/usr/local/bin/ipfs")
AGE = os.environ.get("FC64_AGE_BIN", "/usr/bin/age")
CAST = os.environ.get("FC64_CAST_BIN", "/usr/local/bin/cast")


def api_addr(node: int) -> str:
    return f"/ip4/127.0.0.1/tcp/{API_BASE + node}"


def swarm_addr(node: int) -> str:
    return f"/ip4/127.0.0.1/tcp/{SWARM_BASE + node}"


def ipfs_path(node: int) -> Path:
    return IPFS_ROOT / f"n{node}"


def run(cmd: list[str], *, env: dict | None = None, timeout: int = 600,
        input_bytes: bytes | None = None) -> subprocess.CompletedProcess:

    e = dict(os.environ)
    e.setdefault("LANG", "C.UTF-8")
    if env:
        e.update(env)
    return subprocess.run(cmd, capture_output=True, timeout=timeout,
                          input=input_bytes, env=e)


def ipfs(node: int, args: list[str], *, timeout: int = 600,
         check: bool = True) -> str:

    cmd = [IPFS, "--api", api_addr(node), *args]
    r = run(cmd, env={"IPFS_PATH": str(ipfs_path(node))}, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(
            f"ipfs {' '.join(args)} (node {node}) rc={r.returncode}\n"
            f"stdout: {r.stdout.decode('utf-8', 'replace')[-800:]}\n"
            f"stderr: {r.stderr.decode('utf-8', 'replace')[-800:]}")
    return r.stdout.decode("utf-8", "replace").strip()


def node_online(node: int) -> bool:
    try:
        r = run([IPFS, "--api", api_addr(node), "id"],
                env={"IPFS_PATH": str(ipfs_path(node))}, timeout=30)
        return r.returncode == 0
    except Exception:
        return False


def load_registry() -> dict:

    from platform import util
    p = util.CONTRACT_DIR / "registry.json"
    if not p.exists():
        raise FileNotFoundError(
            f"{p} does not exist —— boot.sh has not run yet (it is responsible for filling the factory contract address back here)")
    return json.loads(p.read_text(encoding="utf-8"))

#!/usr/bin/env python3


from __future__ import annotations

import json
import tempfile
from pathlib import Path

from platform import nodes, util

LIFETIME = "48h"


TTL = "48h"


def _keys() -> dict:

    return json.loads((util.WORKDIR / "keys" / "publisher_names.json")
                      .read_text(encoding="utf-8"))


def generations(doc_id: str) -> list[dict]:

    raise NotImplementedError


def name_of(doc_id: str) -> str:

    try:
        return _keys()[doc_id]["name"]
    except KeyError:
        raise KeyError(f"keys/publisher_names.json has no {doc_id}") from None


def key_of(doc_id: str) -> str:

    try:
        return _keys()[doc_id]["key_name"]
    except KeyError:
        raise KeyError(f"keys/publisher_names.json has no {doc_id}") from None


def key_name_for(doc_id: str, name: str) -> str:

    raise NotImplementedError


def publish(node: int, key_name: str, cid: str, *, seq: int | None = None) -> str:

    raise NotImplementedError


def resolve(node: int, name: str, *, nocache: bool = False,
            timeout: str | None = None) -> str:

    raise NotImplementedError


def resolve_or_none(node: int, name: str, **kw) -> str | None:
    try:
        return resolve(node, name, **kw)
    except Exception:
        return None


def current_record(node: int, name: str) -> bytes | None:

    r = nodes.run([nodes.IPFS, "--api", nodes.api_addr(node),
                   "routing", "get", f"/ipns/{name}"],
                  env={"IPFS_PATH": str(nodes.ipfs_path(node))})
    return r.stdout if r.returncode == 0 and r.stdout else None


def inspect(node: int, name: str) -> dict:

    raise NotImplementedError


def sign(node: int, key_name: str, data: bytes) -> str:

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(data)
        p = Path(fh.name)
    try:
        out = nodes.ipfs(node, ["key", "sign", "-k", key_name, str(p)])
        return json.loads(out)["Signature"]
    finally:
        p.unlink(missing_ok=True)


def verify(node: int, key_or_name: str, signature: str, data: bytes) -> bool:

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(data)
        p = Path(fh.name)
    try:
        r = nodes.run([nodes.IPFS, "--api", nodes.api_addr(node),
                       "key", "verify", "-k", key_or_name,
                       "-s", signature, str(p)],
                      env={"IPFS_PATH": str(nodes.ipfs_path(node))})
        if r.returncode != 0:
            return False
        try:
            return bool(json.loads(r.stdout.decode("utf-8"))["SignatureValid"])
        except (ValueError, KeyError):
            return False
    finally:
        p.unlink(missing_ok=True)


def add(node: int, path: Path, *, only_hash: bool = False) -> str:
    args = ["add", "-Q", "--cid-version=1", "--pin=true"]
    if only_hash:
        args.append("--only-hash")
    out = nodes.ipfs(node, args + [str(path)])
    return out.splitlines()[-1].strip()


def cat(node: int, cid: str) -> bytes:
    r = nodes.run([nodes.IPFS, "--api", nodes.api_addr(node), "cat", cid],
                  env={"IPFS_PATH": str(nodes.ipfs_path(node))})
    if r.returncode != 0:
        raise RuntimeError(f"ipfs cat {cid} (node {node}) rc={r.returncode}: "
                           f"{r.stderr.decode('utf-8', 'replace')[:300]}")
    return r.stdout


def pinned(node: int, cid: str) -> bool:
    try:
        out = nodes.ipfs(node, ["pin", "ls", cid])
    except Exception:
        return False
    return cid in out

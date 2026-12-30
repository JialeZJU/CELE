#!/usr/bin/env python3


from __future__ import annotations

from pathlib import Path

from platform import ipns, nodes, util


def encrypt_to(recipients: list[str], src: Path, out: Path) -> Path:

    src, out = Path(src), Path(out)
    rec = out.with_suffix(out.suffix + ".recipients")
    rec.parent.mkdir(parents=True, exist_ok=True)
    blob = util.recipients_file_bytes(recipients)
    rec.write_bytes(blob)
    r = nodes.run([nodes.AGE, "-R", str(rec), "-o", str(out), str(src)])
    if r.returncode != 0:
        raise RuntimeError("age encryption failed: "
                           + r.stderr.decode("utf-8", "replace")[:400])

    if util.sha256_hex(blob) != util.recipients_root(recipients).split(":", 1)[1]:
        raise AssertionError("recipient file bytes do not match the digest criterion")
    return out


def store(node: int, path: Path) -> str:

    return ipns.add(node, Path(path))


def decrypt(identity: Path, src: Path, out: Path) -> bytes | None:

    r = nodes.run([nodes.AGE, "-d", "-i", str(identity), "-o", str(out), str(src)])
    if r.returncode != 0:
        return None
    return Path(out).read_bytes()


def stanza_count(ciphertext: bytes) -> int:

    n = 0
    for line in ciphertext.split(b"\n"):
        if line.startswith(b"-> "):
            n += 1
    return n

#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

IPFS = "/usr/local/bin/ipfs"
AGE = "/usr/bin/age"
AGE_KEYGEN = "/usr/bin/age-keygen"
CAST = "/usr/local/bin/cast"
IPFS_ROOT = os.environ.get("FC64_IPFS_ROOT", "/var/fc64/ipfs")
ANVIL_URL = os.environ.get("FC64_ANVIL_URL", "http://127.0.0.1:8545")
WORK = Path("/work/axis_s1")


def api(node: int) -> str:
    return f"/ip4/127.0.0.1/tcp/{5001 + node}"


def env_of(node: int) -> dict:
    e = dict(os.environ)
    e["IPFS_PATH"] = f"{IPFS_ROOT}/n{node}"
    return e


def run(cmd, *, node=None, timeout=600, cwd=None):
    return subprocess.run([str(c) for c in cmd], capture_output=True, timeout=timeout,
                          env=env_of(node) if node is not None else dict(os.environ),
                          cwd=cwd)


def out(obj) -> int:
    print(json.dumps(obj, ensure_ascii=False, default=str))
    return 0


def ipfs(node: int, *args, timeout=600):
    r = run([IPFS, "--api", api(node), *args], node=node, timeout=timeout)
    return r.returncode, r.stdout.decode("utf-8", "replace").strip(), \
        r.stderr.decode("utf-8", "replace").strip()


def cat(node: int, cid: str, timeout: int = 60) -> bytes | None:

    try:
        r = run([IPFS, "--api", api(node), "cat", cid], node=node, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    return r.stdout if r.returncode == 0 else None


def add_bytes(node: int, blob: bytes, suffix=".bin") -> str | None:
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as fh:
        fh.write(blob)
        p = Path(fh.name)
    try:
        rc, so, se = ipfs(node, "add", "-Q", "--cid-version=1", "--pin=true", str(p))
        return so.strip().splitlines()[-1] if rc == 0 else None
    finally:
        p.unlink(missing_ok=True)


def sha256_hex(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def recipients_root(pubs) -> str:
    return "sha256:" + sha256_hex(("\n".join(sorted(pubs)) + "\n").encode("utf-8"))


def pub_name(doc_id: str) -> dict:
    m = json.loads((WORK / "keys" / "publisher_names.json").read_text(encoding="utf-8"))
    return m[doc_id]


def _cast_call(sig: str, *args) -> list[str]:
    reg = json.loads((WORK / "contract" / "registry.json").read_text(encoding="utf-8"))
    r = run([CAST, "call", "--rpc-url", ANVIL_URL, reg["address"], sig, *args])
    if r.returncode != 0:
        raise RuntimeError(f"cast call {sig} failed: {r.stderr.decode()[:300]}")
    return [ln.strip() for ln in r.stdout.decode().splitlines() if ln.strip()]


def doc_key(doc_id: str) -> str:
    r = run([CAST, "keccak", doc_id])
    return r.stdout.decode().strip()


def chain_current(doc_id: str) -> dict:
    o = _cast_call("current(bytes32)(uint64,bytes32,bytes32)", doc_key(doc_id))
    return {"version": int(o[0]),
            "content_hash": "sha256:" + o[1].lower().replace("0x", ""),
            "recipients_root": "sha256:" + o[2].lower().replace("0x", "")}


def chain_publisher(doc_id: str, version: int) -> str:

    o = _cast_call("publisherOf(bytes32,uint64)(string)", doc_key(doc_id),
                   str(version))
    return (o[0] if o else "").strip().strip('"')


def chain_address() -> str:
    reg = json.loads((WORK / "contract" / "registry.json").read_text(encoding="utf-8"))
    return reg["address"]


def cmd_chain(a) -> int:
    if a.doc:
        outd = {}
        for d in a.doc:
            c = chain_current(d)
            c["publisher"] = chain_publisher(d, c["version"])
            outd[d] = c
        return out({"ok": True, "docs": outd})
    return out({"ok": True, "address": chain_address()})


def cmd_publisher(a) -> int:
    return out({"ok": True, "doc": a.doc, "version": a.version,
                "publisher": chain_publisher(a.doc, int(a.version))})


def cmd_cat(a) -> int:
    blob = cat(a.node, a.cid, a.timeout)
    if blob is None:
        return out({"ok": False, "cid": a.cid, "error": "cat failed"})
    if a.out:
        Path(a.out).write_bytes(blob)
    return out({"ok": True, "cid": a.cid, "bytes": len(blob),
                "sha256": sha256_hex(blob)})


def cmd_stanza(a) -> int:
    blob = cat(a.node, a.cid)
    if blob is None:
        return out({"ok": False, "error": "cat failed"})
    n = 0
    for line in blob.split(b"\n"):
        if line.startswith(b"-> "):
            n += 1
    return out({"ok": True, "cid": a.cid, "stanzas": n})


def cmd_manifest_root(a) -> int:

    blob = cat(a.node, a.cid, a.timeout)
    if blob is None:
        return out({"ok": False, "cid": a.cid, "why": "Unavailable"})
    try:
        obj = json.loads(blob.decode("utf-8"))
        man = obj["manifest"]
    except Exception as exc:
        return out({"ok": False, "cid": a.cid,
                    "why": f"Not a signed envelope: {type(exc).__name__}"})
    return out({"ok": True, "cid": a.cid, "version": man.get("version"),
                "recipients_root": man.get("recipients_root"),
                "content_hash": man.get("content_hash"),
                "publisher": man.get("publisher"),
                "doc_id": man.get("doc_id")})


def cmd_decrypt(a) -> int:

    blob = cat(a.node, a.cid)
    if blob is None:
        return out({"ok": False, "error": "cat failed", "cid": a.cid})
    with tempfile.TemporaryDirectory() as td:
        ct = Path(td) / "ct.age"
        ct.write_bytes(blob)
        pt = Path(td) / "pt.bin"
        r = run([AGE, "-d", "-i", a.identity, "-o", str(pt), str(ct)])
        if r.returncode != 0 or not pt.exists():
            return out({"ok": True, "decrypted": False, "cid": a.cid,
                        "identity": a.identity,
                        "err": r.stderr.decode("utf-8", "replace")[:200]})
        body = pt.read_bytes()
    return out({"ok": True, "decrypted": True, "cid": a.cid,
                "identity": a.identity, "bytes": len(body),
                "sha256": "sha256:" + sha256_hex(body)})


def cmd_verify_identity(a) -> int:
    r = run([AGE_KEYGEN, "-y", a.identity])
    return out({"ok": r.returncode == 0,
                "pubkey": r.stdout.decode().strip(),
                "matches": r.stdout.decode().strip() == a.expect})


def cmd_platform_verify(a) -> int:

    cmd = [sys.executable if Path(sys.executable).name.startswith("python") else "python3",
           "-m", "platform.cli", "verify"]
    if a.node is not None:
        cmd += ["--node", str(a.node)]
    t0 = time.time()
    r = run(cmd, cwd=str(WORK), timeout=a.timeout)
    rep_path = WORK / "state" / "verify_report.json"
    body = None
    if rep_path.exists():
        try:
            body = json.loads(rep_path.read_text(encoding="utf-8"))
        except Exception as exc:
            body = {"unreadable": str(exc)[:200]}
    return out({"rc": r.returncode, "seconds": round(time.time() - t0, 2),
                "stdout_tail": r.stdout.decode("utf-8", "replace")[-600:],
                "stderr_tail": r.stderr.decode("utf-8", "replace")[-600:],
                "report": body})


def cmd_resolve(a) -> int:
    args = ["name", "resolve", "-r"]
    if a.nocache:
        args.append("--nocache")
    args.append("/ipns/" + pub_name(a.doc)["name"])
    rc, so, se = ipfs(a.node, *args, timeout=180)
    cid = None
    for tok in so.split():
        if tok.startswith("/ipfs/"):
            cid = tok[len("/ipfs/"):]
    return out({"ok": rc == 0, "node": a.node, "cid": cid, "raw": so[:200],
                "err": se[:200]})


def cmd_seq(a) -> int:

    rc, so, se = ipfs(a.node, "routing", "get", "/ipns/" + pub_name(a.doc)["name"])
    if rc != 0:
        return out({"ok": False, "err": se[:200]})
    with tempfile.NamedTemporaryFile(suffix=".rec", delete=False) as fh:
        fh.write(so.encode("latin-1", "ignore"))
        p = Path(fh.name)
    try:
        r = run([IPFS, "--api", api(a.node), "name", "inspect", "--verify",
                 pub_name(a.doc)["name"], str(p)], node=a.node)
        text = r.stdout.decode("utf-8", "replace")
    finally:
        p.unlink(missing_ok=True)
    d = {}
    for line in text.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            d[k.strip().lower()] = v.strip().strip('"')
    return out({"ok": True, "sequence": d.get("sequence"),
                "value": d.get("value"), "valid": d.get("valid"),
                "validity": d.get("validity")})


def cmd_publish_path(a) -> int:

    args = ["name", "publish", "--resolve=false",
            "-k", pub_name(a.doc)["key_name"], "-t", a.lifetime, "--ttl", a.ttl]
    if a.sequence is not None:
        args += ["--sequence", str(a.sequence)]
    args.append("/ipfs/" + a.cid)
    rc, so, se = ipfs(a.node, *args, timeout=300)
    return out({"ok": rc == 0, "out": so[:200], "err": se[:300]})


def cmd_make_manifest(a) -> int:

    man = {"doc_id": a.doc, "version": a.version,
           "content_hash": a.content_hash, "recipients_root": a.recipients_root,
           "ciphertext_cid": a.ct_cid, "publisher": pub_name(a.doc)["name"],
           "prev_manifest_cid": a.prev}
    data = canonical(man)
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(data)
        dp = Path(fh.name)
    try:
        r = run([IPFS, "--api", api(a.node), "key", "sign", "-k", a.sign_key,
                 str(dp)], node=a.node)
        if r.returncode != 0:
            return out({"ok": False, "err": r.stderr.decode()[:300]})
        sig = json.loads(r.stdout.decode())["Signature"]
    finally:
        dp.unlink(missing_ok=True)
    if a.sign_key_only_sig:
        return out({"ok": True, "signature": sig})
    env_bytes = canonical({"manifest": man, "signature": sig})
    cid = add_bytes(a.node, env_bytes, ".json")
    return out({"ok": bool(cid), "cid": cid, "manifest": man})


def cmd_encrypt(a) -> int:

    pubs = json.loads(Path(a.recipients_json).read_text(encoding="utf-8"))
    src = Path(a.src)
    with tempfile.TemporaryDirectory() as td:
        rec = Path(td) / "recipients.txt"
        rec.write_bytes(("\n".join(sorted(pubs)) + "\n").encode())
        ct = Path(td) / "ct.age"
        r = run([AGE, "-R", str(rec), "-o", str(ct), str(src)])
        if r.returncode != 0:
            return out({"ok": False, "err": r.stderr.decode()[:300]})
        blob = ct.read_bytes()
    cid = add_bytes(a.node, blob, ".age")
    return out({"ok": bool(cid), "cid": cid, "stanzas":
                sum(1 for ln in blob.split(b"\n") if ln.startswith(b"-> ")),
                "root": recipients_root(pubs)})


def cmd_node_shutdown(a) -> int:
    ipfs(a.node, "shutdown", timeout=60)
    time.sleep(1.0)
    rc, _, _ = ipfs(a.node, "id", timeout=20)
    return out({"ok": True, "node": a.node, "still_up": rc == 0})


def cmd_node_restart(a) -> int:

    ipfs(a.node, "shutdown", timeout=60)
    time.sleep(1.0)
    log = open(f"/tmp/fc64-node{a.node}.log", "ab")
    subprocess.Popen([IPFS, "daemon", "--init=false"],
                     stdout=log, stderr=log, env=env_of(a.node),
                     start_new_session=True)
    t = 0
    while t < 200:
        rc, _, _ = ipfs(a.node, "id", timeout=20)
        if rc == 0:
            break
        time.sleep(0.3); t += 1

    peers = {}
    for j in range(4):
        if j == a.node:
            continue
        rc, so, _ = ipfs(j, "config", "Identity.PeerID", timeout=30)
        if rc == 0:
            peers[j] = so.strip()
    for j, pid in peers.items():
        ipfs(a.node, "swarm", "connect", f"/ip4/127.0.0.1/tcp/{4001 + j}/p2p/{pid}",
             timeout=60)
    time.sleep(1.0)
    n = 0
    rc, so, _ = ipfs(a.node, "swarm", "peers", timeout=30)
    if rc == 0:
        n = len([x for x in so.splitlines() if x.strip()])
    return out({"ok": True, "node": a.node, "peers": n})


def cmd_mesh(a) -> int:

    peers = {}
    for j in range(4):
        rc, so, _ = ipfs(j, "config", "Identity.PeerID", timeout=30)
        if rc == 0:
            peers[j] = so.strip()
    for i in range(4):
        if i not in peers:
            continue
        for j, pid in peers.items():
            if i == j:
                continue
            ipfs(i, "swarm", "connect", f"/ip4/127.0.0.1/tcp/{4001 + j}/p2p/{pid}",
                 timeout=60)
    counts = {}
    for i in range(4):
        rc, so, _ = ipfs(i, "swarm", "peers", timeout=30)
        counts[i] = len([x for x in so.splitlines() if x.strip()]) if rc == 0 else -1
    return out({"ok": all(v >= 3 for v in counts.values()), "peers": counts})


def cmd_daemons_up(a) -> int:
    for i in range(4):
        rc, _, _ = ipfs(i, "id", timeout=20)
        if rc != 0:
            cmd_node_restart(argparse.Namespace(node=i))
    return out({"ok": True})


def build() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("chain"); p.add_argument("--doc", action="append", default=[])
    p.set_defaults(fn=cmd_chain)

    p = sub.add_parser("publisher")
    p.add_argument("--doc", required=True); p.add_argument("--version", required=True)
    p.set_defaults(fn=cmd_publisher)

    p = sub.add_parser("cat")
    p.add_argument("--cid", required=True); p.add_argument("--node", type=int, default=1)
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--out"); p.set_defaults(fn=cmd_cat)

    p = sub.add_parser("stanza")
    p.add_argument("--cid", required=True); p.add_argument("--node", type=int, default=1)
    p.set_defaults(fn=cmd_stanza)

    p = sub.add_parser("manifest-root")
    p.add_argument("--cid", required=True); p.add_argument("--node", type=int, default=0)
    p.add_argument("--timeout", type=int, default=60)
    p.set_defaults(fn=cmd_manifest_root)

    p = sub.add_parser("decrypt")
    p.add_argument("--identity", required=True); p.add_argument("--cid", required=True)
    p.add_argument("--node", type=int, default=1); p.set_defaults(fn=cmd_decrypt)

    p = sub.add_parser("verify-identity")
    p.add_argument("--identity", required=True); p.add_argument("--expect", required=True)
    p.set_defaults(fn=cmd_verify_identity)

    p = sub.add_parser("platform-verify")
    p.add_argument("--node", type=int, default=None)
    p.add_argument("--timeout", type=int, default=1800)
    p.set_defaults(fn=cmd_platform_verify)

    p = sub.add_parser("resolve")
    p.add_argument("--doc", required=True); p.add_argument("--node", type=int, default=1)
    p.add_argument("--nocache", action="store_true"); p.set_defaults(fn=cmd_resolve)

    p = sub.add_parser("seq")
    p.add_argument("--doc", required=True); p.add_argument("--node", type=int, default=0)
    p.set_defaults(fn=cmd_seq)

    p = sub.add_parser("publish-path")
    p.add_argument("--doc", required=True); p.add_argument("--cid", required=True)
    p.add_argument("--node", type=int, default=0); p.add_argument("--sequence", type=int)
    p.add_argument("--lifetime", default="48h"); p.add_argument("--ttl", default="48h")
    p.set_defaults(fn=cmd_publish_path)

    p = sub.add_parser("make-manifest")
    p.add_argument("--doc", required=True); p.add_argument("--version", type=int, required=True)
    p.add_argument("--content-hash", required=True); p.add_argument("--recipients-root", required=True)
    p.add_argument("--ct-cid", required=True); p.add_argument("--prev", default=None)
    p.add_argument("--sign-key", required=True); p.add_argument("--node", type=int, default=0)
    p.add_argument("--sign-key-only-sig", action="store_true")
    p.set_defaults(fn=cmd_make_manifest)

    p = sub.add_parser("encrypt")
    p.add_argument("--recipients-json", required=True); p.add_argument("--src", required=True)
    p.add_argument("--node", type=int, default=0); p.set_defaults(fn=cmd_encrypt)

    p = sub.add_parser("node-shutdown"); p.add_argument("--node", type=int, required=True)
    p.set_defaults(fn=cmd_node_shutdown)

    p = sub.add_parser("node-restart"); p.add_argument("--node", type=int, required=True)
    p.set_defaults(fn=cmd_node_restart)

    sub.add_parser("mesh").set_defaults(fn=cmd_mesh)
    sub.add_parser("daemons-up").set_defaults(fn=cmd_daemons_up)
    return ap


if __name__ == "__main__":
    _a = build().parse_args()
    sys.exit(_a.fn(_a))

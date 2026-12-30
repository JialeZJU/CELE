#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

WORK = Path(os.environ.get("WORKDIR", "/work/axis_s1"))
sys.path.insert(0, str(WORK))
sys.path.insert(0, str(WORK / "scripts"))

from platform import chain, cli, ipns, nodes, util
import genesis_rosters as gr

PRISTINE = Path(os.environ.get("FC64_PRISTINE", "/opt/axis_s1_image/fc64/pristine"))
WORKBASE = Path(os.environ.get("FC64_WORKBASE", "/opt/axis_s1_image/fc64/work_base"))
CURRENT_VERSION = 3
VERSIONS_PUBLISHED = (1, 2)


ANVIL_FAUCET_PK = ("0xac0974bec39a17e36ba4a6b4d238ff944bacb478"
                   "cbed5efcae784d7bf4f2ff80")


def sh(cmd, **kw) -> subprocess.CompletedProcess:
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)


def solc_compile(outdir: Path) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    src = WORK / "contract" / "DocRegistry.sol"
    r = sh(["solc", "--abi", "--bin", "--optimize", "--overwrite",
            "-o", str(outdir), str(src)])
    if r.returncode != 0:
        raise SystemExit(f"solc failed:\n{r.stdout}\n{r.stderr}")


def commit(doc_id, version, content_hash, recipients_root, admin_pk, address):


    key = chain.doc_key(doc_id)
    r = sh([nodes.CAST, "send", "--rpc-url", nodes.ANVIL_URL,
            "--private-key", admin_pk, address,
            "commit(bytes32,uint64,bytes32,bytes32)",
            key, str(version),
            "0x" + content_hash.split(":", 1)[1],
            "0x" + recipients_root.split(":", 1)[1]])
    if r.returncode != 0:
        raise SystemExit(f"commit({doc_id},{version}) failed: {r.stderr[:600]}")


def bind_publisher(doc_id, version, publisher_name, admin_pk, address):

    key = chain.doc_key(doc_id)
    r = sh([nodes.CAST, "send", "--rpc-url", nodes.ANVIL_URL,
            "--private-key", admin_pk, address,
            "bindPublisher(bytes32,uint64,string)",
            key, str(version), publisher_name])
    if r.returncode != 0:
        raise SystemExit(
            f"bindPublisher({doc_id},{version}) failed: {r.stderr[:600]}")


def publisher_generation(doc_id: str, gen: int) -> str:

    tbl = json.loads((WORK / "keys" / "publisher_names.json")
                     .read_text(encoding="utf-8"))
    gens = tbl[doc_id].get("generations") or []
    for g in gens:
        if int(g["gen"]) == gen:
            return g["name"]
    raise SystemExit(f"{doc_id}: generation table lacks generation {gen}")


def _read_publisher(doc_id: str, version: int, address: str) -> str:

    r = sh([nodes.CAST, "call", "--rpc-url", nodes.ANVIL_URL, address,
            "publisherOf(bytes32,uint64)(string)",
            chain.doc_key(doc_id), str(version)])
    got = r.stdout.strip().strip('"')
    want = publisher_generation(doc_id, 1 if version < CURRENT_VERSION else 2)
    if got != want:
        raise SystemExit(f"genesis: publisherOf({doc_id}, {version}) readback = {got!r} "
                         f"!= expected {want!r}")
    return got


def frozen_matrix(keys: dict, version: int) -> dict:

    roster = json.loads((WORK / "contract" / "roster.json").read_text(encoding="utf-8"))
    return {"note": f"construct period frozen view (v {version})",
            "orgs": roster["orgs"], "member_keys": roster["member_keys"],
            "docs": {d: {"recipients": gr.recipients_for(d, version)}
                     for d in cli.doc_ids()}}


def _replicate(entries) -> None:

    for node in range(1, nodes.NODE_COUNT):
        for e in entries:
            for cid in (e["manifest_cid"], e["ciphertext_cid"]):
                nodes.ipfs(node, ["pin", "add", cid], timeout=600)

    for node in range(1, nodes.NODE_COUNT):
        out = nodes.ipfs(node, ["pin", "ls", "--type=recursive"])
        for e in entries:
            for cid in (e["manifest_cid"], e["ciphertext_cid"]):
                if cid not in out:
                    raise SystemExit(
                        f"genesis: node {node} has no pinned {cid} —— factory state"
                        f"'pinned on 4 nodes' does not hold")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--abi-dir", default=str(PRISTINE / "abi"))
    a = ap.parse_args()

    PRISTINE.mkdir(parents=True, exist_ok=True)
    (WORKBASE / "state").mkdir(parents=True, exist_ok=True)
    docs = cli.doc_ids()
    keys = cli.member_keys()


    solc_compile(Path(a.abi_dir))
    abi_text = (Path(a.abi_dir) / "DocRegistry.abi").read_text(encoding="utf-8")
    bytecode = (Path(a.abi_dir) / "DocRegistry.bin").read_text(encoding="utf-8").strip()

    (Path(a.abi_dir) / "DocRegistry.json").write_text(
        json.dumps({"abi": json.loads(abi_text), "bin": bytecode},
                   ensure_ascii=False), encoding="utf-8")


    w = sh([nodes.CAST, "wallet", "new"])
    admin_pk = next(ln.split()[-1] for ln in w.stdout.splitlines()
                    if "Private key" in ln)
    admin_addr = next(ln.split()[-1] for ln in w.stdout.splitlines()
                      if ln.strip().startswith("Address"))

    r = sh([nodes.CAST, "send", "--rpc-url", nodes.ANVIL_URL,
            "--private-key", ANVIL_FAUCET_PK, "--value", "10ether", admin_addr])
    if r.returncode != 0:
        raise SystemExit(f"fund admin failed: {r.stderr[:400]}")

    d = sh([nodes.CAST, "send", "--rpc-url", nodes.ANVIL_URL,
            "--private-key", admin_pk, "--create", "0x" + bytecode, "--json"])
    if d.returncode != 0:
        raise SystemExit(f"deploy failed: {d.stderr[:800]}")
    address = json.loads(d.stdout)["contractAddress"]

    util.dump_json(PRISTINE / "registry.json",
                   {"address": address, "abi": json.loads(abi_text),
                    "admin": admin_addr, "chain_id": 31337,
                    "solc": sh(["solc", "--version"]).stdout.splitlines()[1]})


    shutil.copy2(PRISTINE / "registry.json",
                 util.CONTRACT_DIR / "registry.json")
    print(f"genesis: DocRegistry @ {address} (admin {admin_addr})")


    produced: dict = {d: {"versions": {}} for d in docs}
    for v in VERSIONS_PUBLISHED:
        util.dump_json(util.STATE_DIR / "roster_cache.json", frozen_matrix(keys, v))
        for doc in docs:
            commit(doc, v, gr.content_hash(doc, v),
                   util.recipients_root([keys[m] for m in gr.recipients_for(doc, v)]),
                   admin_pk, address)


            bind_publisher(doc, v, publisher_generation(doc, 1), admin_pk, address)
        rc = cli.main(["inventory", "--node", "0"]) or cli.main(["publish", "--node", "0"])
        if rc != 0:
            raise SystemExit(f"genesis: publish v{v} failed rc={rc}")
        got = util.load_json(util.STATE_DIR / "publish_manifest.json")["docs"]
        for doc in docs:
            g = got[doc]
            produced[doc]["versions"][str(v)] = {
                "version": v,
                "manifest_cid": g["manifest_cid"],
                "ciphertext_cid": g["ciphertext_cid"],
                "content_hash": g["content_hash"],
                "recipients_root": g["recipients_root"],
                "prev_manifest_cid": g["prev_manifest_cid"],
            }
        print(f"genesis: published v{v} for {len(docs)} docs")
        _replicate([produced[doc]["versions"][str(v)] for doc in docs])
        print(f"genesis: v{v} replicated to nodes 1..{nodes.NODE_COUNT - 1}")


    for doc in docs:
        commit(doc, CURRENT_VERSION, gr.content_hash(doc, CURRENT_VERSION),
               util.recipients_root([keys[m] for m in gr.recipients_v3(doc)]),
               admin_pk, address)
        bind_publisher(doc, CURRENT_VERSION, publisher_generation(doc, 2),
                       admin_pk, address)
    print(f"genesis: committed v{CURRENT_VERSION} as current for {len(docs)} docs "
          f"(publisher -> generation 2)")


    v2_matrix = frozen_matrix(keys, 2)
    util.dump_json(PRISTINE / "roster_v2.json", v2_matrix)
    util.dump_json(util.STATE_DIR / "roster_cache.json", v2_matrix)


    util.dump_json(WORKBASE / "state" / "chain.json",
                   {"address": address,
                    "publishers": {doc: ipns.name_of(doc) for doc in docs},
                    "publisher_of": {doc: {str(v): _read_publisher(doc, v, address)
                                           for v in range(1, CURRENT_VERSION + 1)}
                                     for doc in docs},
                    "docs": {doc: {"current": chain.current(doc),
                                   "history": {str(v): chain.version(doc, v)
                                               for v in range(1, CURRENT_VERSION + 1)},
                                   "versions": produced[doc]["versions"]}
                             for doc in docs}})
    shutil.copy2(PRISTINE / "registry.json", WORKBASE / "state" / "registry.json")
    print(f"genesis: chain dump -> {WORKBASE / 'state' / 'chain.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

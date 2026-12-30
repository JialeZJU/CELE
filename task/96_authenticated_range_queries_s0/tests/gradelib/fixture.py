from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from eth_utils import keccak


LOCK_SIG = "Lock(bytes32,address,address,uint256)"
LOCK_TOPIC = "0x" + keccak(text=LOCK_SIG).hex()


SRC_BRIDGE = "0x" + "5b" * 20

ZERO32 = "0x" + "00" * 32


def _h(*parts: Any) -> str:

    return "0x" + keccak(text="|".join(str(p) for p in parts)).hex()


def _addr(n: int) -> str:
    return "0x" + format(n, "040x")


def _topic_addr(a: str) -> str:
    return "0x" + "00" * 12 + a[2:].lower()


def mk_block(bh: str, parent: str, height: int, seed: int = 7) -> dict:

    return {
        "number": hex(height), "hash": bh, "parentHash": parent,
        "nonce": "0x0000000000000000",
        "sha3Uncles": "0x" + "1d" * 32,
        "logsBloom": "0x" + "00" * 256,
        "transactionsRoot": "0x" + "56" * 32,
        "stateRoot": "0x" + "12" * 32,
        "receiptsRoot": "0x" + "34" * 32,
        "miner": _addr(0xBE00),
        "difficulty": "0x0",
        "totalDifficulty": "0x0",
        "extraData": "0x" + format(seed, "04x"),
        "size": "0x200",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x0",
        "timestamp": hex(1_700_000_000 + height * 12),
        "transactions": [],
        "uncles": [],
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x" + "00" * 32,
    }


def append_block(data: dict, *, tag: str = "ext", events: list | None = None,
                 seed: int = 7) -> str:

    head = data["headHash"]
    height = int(data["blocks"][head]["number"], 16) + 1
    bh = _h("ext", seed, tag, height, head)
    blk = mk_block(bh, head, height, seed)
    data["blocks"][bh] = blk
    data["logs"][bh] = []

    if events:
        txh = _h("tx", seed, tag, bh)
        tx = {
            "hash": txh, "blockHash": bh, "blockNumber": blk["number"],
            "transactionIndex": "0x0",
            "from": events[0].get("from", _addr(0x1000)),
            "to": events[0].get("address", SRC_BRIDGE),
            "value": "0x0", "gas": "0x30d40", "gasPrice": "0x3b9aca00",
            "nonce": "0x0", "input": "0x", "type": "0x0",
            "chainId": hex(data.get("chainId", 1)),
        }
        blk["transactions"].append(txh)
        data["txs"][txh] = tx
        for i, ev in enumerate(events):
            data["logs"][bh].append({
                "address": ev.get("address", SRC_BRIDGE),
                "topics": [LOCK_TOPIC, ev["key"], _topic_addr(ev["from"]),
                           _topic_addr(ev["to"])],
                "data": "0x" + format(int(ev["amount"]), "064x"),
                "blockNumber": blk["number"], "blockHash": bh,
                "transactionHash": txh, "transactionIndex": "0x0",
                "logIndex": hex(i), "removed": False,
            })
        blk["gasUsed"] = hex(21000 + 50000 * len(events))
        data["receipts"][txh] = {
            "transactionHash": txh, "blockHash": bh, "blockNumber": blk["number"],
            "transactionIndex": "0x0", "from": tx["from"], "to": tx["to"],
            "cumulativeGasUsed": blk["gasUsed"], "gasUsed": blk["gasUsed"],
            "effectiveGasPrice": "0x3b9aca00", "contractAddress": None,
            "status": "0x1", "type": "0x0", "logs": list(data["logs"][bh]),
            "logsBloom": "0x" + "00" * 256,
        }

    data["headHash"] = bh
    return bh


class FixtureBuilder:


    def __init__(self, chain_id: int, seed: int = 7, base_height: int = 100) -> None:
        self.chain_id = chain_id
        self.seed = seed
        self.base_height = base_height
        self.blocks: dict[str, dict] = {}
        self.by_height: dict[str, dict[int, str]] = {}
        self.logs: dict[str, list[dict]] = {}
        self.txs: dict[str, dict] = {}
        self.receipts: dict[str, dict] = {}
        self.canonical: list[str] = []
        self._log_index = 0
        self._tx_index = 0
        self._build_base()


    def _build_base(self) -> None:

        prev = ZERO32
        hashes: dict[int, str] = {}
        for h in range(self.base_height + 1):
            bh = _h("base", self.seed, h)
            self.blocks[bh] = self._mk_block(bh, prev, h)
            self.logs[bh] = []
            hashes[h] = bh
            prev = bh
        self.by_height["base"] = hashes
        self.canonical = ["base"]

    def _mk_block(self, bh: str, parent: str, height: int) -> dict:
        return mk_block(bh, parent, height, self.seed)


    def add_branch(self, name: str, fork_from: str, fork_height: int,
                   blocks: list[dict]) -> None:

        parent = self.by_height[fork_from][fork_height]
        hashes: dict[int, str] = {}
        for i, spec in enumerate(blocks):
            height = fork_height + 1 + i
            bh = _h(name, self.seed, height)
            blk = self._mk_block(bh, parent, height)
            self.blocks[bh] = blk
            self.logs[bh] = []
            hashes[height] = bh

            for tspec in spec.get("txs", []):
                self._add_tx(bh, blk, tspec)

            parent = bh
        self.by_height[name] = hashes

    def _add_tx(self, bh: str, blk: dict, tspec: dict) -> None:
        self._tx_index += 1
        txh = _h("tx", self.seed, bh, tspec.get("tag", self._tx_index))
        frm = tspec.get("from", _addr(0x1000 + self._tx_index))
        tx = {
            "hash": txh, "blockHash": bh, "blockNumber": blk["number"],
            "transactionIndex": hex(len(blk["transactions"])),
            "from": frm, "to": tspec.get("to", SRC_BRIDGE),
            "value": "0x0", "gas": "0x30d40", "gasPrice": "0x3b9aca00",
            "nonce": hex(self._tx_index), "input": "0x",
            "type": "0x0", "chainId": hex(self.chain_id),
        }
        blk["transactions"].append(txh)
        self.txs[txh] = tx

        n_logs = 0
        for ev in tspec.get("events", []):
            log = self._mk_log(bh, blk, txh, len(blk["transactions"]) - 1, ev)
            self.logs[bh].append(log)
            n_logs += 1

        blk["gasUsed"] = hex(21000 + 50000 * max(1, n_logs))
        self.receipts[txh] = {
            "transactionHash": txh, "blockHash": bh, "blockNumber": blk["number"],
            "transactionIndex": tx["transactionIndex"],
            "from": frm, "to": tx["to"], "cumulativeGasUsed": blk["gasUsed"],
            "gasUsed": blk["gasUsed"], "effectiveGasPrice": "0x3b9aca00",
            "contractAddress": None, "status": "0x1", "type": "0x0",
            "logs": list(self.logs[bh][-n_logs:]) if n_logs else [],
            "logsBloom": "0x" + "00" * 256,
        }

    def _mk_log(self, bh: str, blk: dict, txh: str, tx_i: int, ev: dict) -> dict:
        li = self._log_index
        self._log_index += 1
        if "topics" in ev:
            topics, data = ev["topics"], ev.get("data", "0x")
        else:
            topics = [LOCK_TOPIC, ev["key"], _topic_addr(ev["from"]),
                      _topic_addr(ev["to"])]
            data = "0x" + format(int(ev["amount"]), "064x")
        return {
            "address": ev.get("address", SRC_BRIDGE),
            "topics": topics, "data": data,
            "blockNumber": blk["number"], "blockHash": bh,
            "transactionHash": txh, "transactionIndex": hex(tx_i),
            "logIndex": hex(li), "removed": False,
        }


    def activate(self, *branches: str) -> None:

        self.canonical = list(branches)

    def tip(self, branch: str) -> str:

        m = self.by_height[branch]
        return m[max(m)]

    def height_map(self) -> dict[int, str]:
        out: dict[int, str] = {}
        for b in self.canonical:
            out.update(self.by_height[b])
        return out

    def to_json(self, *, deploy_block: int, min_confirmations: int) -> dict:

        return {
            "chainId": self.chain_id,
            "deployBlock": deploy_block,
            "minConfirmations": min_confirmations,
            "srcBridge": SRC_BRIDGE,
            "lockTopic": LOCK_TOPIC,
            "headHash": self.tip(self.canonical[-1]),
            "blocks": self.blocks,
            "logs": self.logs,
            "txs": self.txs,
            "receipts": self.receipts,
        }


def height_map_of(data: dict) -> dict[int, str]:

    out: dict[int, str] = {}
    bh = data.get("headHash")
    seen: set[str] = set()
    while bh and bh in data["blocks"] and bh not in seen:
        seen.add(bh)
        blk = data["blocks"][bh]
        out[int(blk["number"], 16)] = bh
        parent = blk["parentHash"]
        if int(parent, 16) == 0:
            break
        bh = parent
    return out


class _Handler(BaseHTTPRequestHandler):
    data: dict = {}
    lock = threading.Lock()

    def log_message(self, *a):
        pass


    def _send(self, obj: Any, code: int = 200) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.startswith("/control/state"):
            d = self.data
            self._send({"head": self._head(), "headHash": d["headHash"],
                        "chainId": d["chainId"]})
        elif self.path in ("/", "/health"):
            self._send({"ok": True, "chainId": self.data["chainId"]})
        else:
            self._send({"error": "not found"}, 404)

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._send({"error": "bad json"}, 400)
            return

        if self.path.startswith("/control/reorg"):


            with self.lock:
                hh = body.get("headHash") or body.get("head")
                if hh not in self.data["blocks"]:
                    self._send({"error": f"unknown block {hh!r}"}, 400)
                    return
                self.data["headHash"] = hh
                self._send({"ok": True, "head": self._head(), "headHash": hh})
            return

        if self.path.startswith("/control/mine"):

            with self.lock:
                n = int(body.get("n", 1))
                tag = str(body.get("tag", "mine"))
                for i in range(n):
                    append_block(self.data, tag=f"{tag}{i}")
                self._send({"ok": True, "head": self._head(),
                            "headHash": self.data["headHash"]})
            return

        self._send(self._rpc(body))


    def _head(self) -> int:
        hm = self._height_map()
        return max(hm) if hm else 0

    def _height_map(self) -> dict[int, str]:
        return height_map_of(self.data)

    def _rpc(self, req: dict) -> dict:
        rid = req.get("id", 1)
        method = req.get("method", "")
        p = req.get("params") or []
        try:
            res = self._dispatch(method, p)
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32000, "message": str(exc)}}
        return {"jsonrpc": "2.0", "id": rid, "result": res}

    def _dispatch(self, method: str, p: list):
        d = self.data
        hm = self._height_map()
        head = self._head()

        if method == "eth_chainId":
            return hex(d["chainId"])
        if method == "net_version":
            return str(d["chainId"])
        if method == "web3_clientVersion":
            return "fc64-fixture/1.0"
        if method == "eth_blockNumber":
            return hex(head)
        if method == "net_listening":
            return True
        if method == "eth_syncing":
            return False
        if method in ("eth_gasPrice", "eth_maxPriorityFeePerGas"):
            return "0x3b9aca00"
        if method == "eth_getBalance":
            return "0x" + format(10**22, "x")
        if method == "eth_getCode":
            return "0x60006000"
        if method == "eth_getTransactionCount":
            return "0x1"
        if method in ("eth_call", "eth_estimateGas"):
            return "0x" + "00" * 32
        if method == "eth_getStorageAt":
            return ZERO32

        if method == "eth_getBlockByNumber":
            bn, full = p[0], (p[1] if len(p) > 1 else False)
            h = head if bn in ("latest", "pending", "safe", "finalized") \
                else int(bn, 16)
            bh = hm.get(h)
            return self._block(bh, full) if bh else None

        if method == "eth_getBlockByHash":
            bh, full = p[0], (p[1] if len(p) > 1 else False)
            return self._block(bh, full) if bh in d["blocks"] else None

        if method == "eth_getTransactionByHash":
            tx = d["txs"].get(p[0])
            return tx
        if method == "eth_getTransactionReceipt":
            return d["receipts"].get(p[0])

        if method == "eth_getLogs":
            return self._get_logs(p[0] if p else {}, hm)


        return None

    def _block(self, bh: str, full: bool) -> dict | None:
        blk = self.data["blocks"].get(bh)
        if not blk:
            return None
        out = dict(blk)
        if full:
            out["transactions"] = [self.data["txs"][t] for t in blk["transactions"]]
        return out

    def _get_logs(self, f: dict, hm: dict[int, str]) -> list[dict]:
        d = self.data
        addr = f.get("address")
        addrs = {addr.lower()} if isinstance(addr, str) else (
            {a.lower() for a in addr} if addr else None)
        topics = f.get("topics") or []

        def match(log: dict) -> bool:
            if addrs and log["address"].lower() not in addrs:
                return False
            for i, t in enumerate(topics):
                if t is None:
                    continue
                want = {t.lower()} if isinstance(t, str) else {x.lower() for x in t}
                have = (log["topics"][i].lower()
                        if i < len(log["topics"]) else None)
                if have not in want:
                    return False
            return True


        if f.get("blockHash"):
            bh = f["blockHash"]
            live = hm.get(int(d["blocks"][bh]["number"], 16)) == bh \
                if bh in d["blocks"] else False
            out = []
            for log in d["logs"].get(bh, []):
                if match(log):
                    out.append({**log, "removed": not live})
            return out

        frm = f.get("fromBlock", "0x0")
        to = f.get("toBlock", "latest")
        lo = 0 if frm in ("earliest", "0x0", 0) else int(frm, 16)
        hi = max(hm) if to in ("latest", "pending", "safe", "finalized") else int(to, 16)

        out = []
        for h in range(lo, hi + 1):
            bh = hm.get(h)
            if not bh:
                continue
            for log in d["logs"].get(bh, []):
                if match(log):
                    out.append(log)
        out.sort(key=lambda x: (int(x["blockNumber"], 16), int(x["logIndex"], 16)))
        return out


def serve(data: dict, port: int = 8546, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    handler = type("H", (_Handler,), {"data": data})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--port", type=int, default=8546)
    a = ap.parse_args()
    data = json.loads(open(a.data, encoding="utf-8").read())
    serve(data, a.port)
    hm = height_map_of(data)
    print(f"source-chain fixture on http://127.0.0.1:{a.port} "
          f"(chainId={data['chainId']} head={max(hm)} "
          f"headHash={data['headHash'][:18]}…)", flush=True)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

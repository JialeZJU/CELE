#!/usr/bin/env python3


from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import leases
from services import policy
from services import site
from services import verifier


CHALLENGES: dict[str, dict] = {}


def issue_challenge(dev_name: str) -> dict:
    raise NotImplementedError


def nonce_is_fresh(dev_name: str, nonce: str) -> bool:

    raise NotImplementedError


def consume_challenge(nonce: str) -> None:
    raise NotImplementedError


def capability_is_valid(cap: dict) -> tuple[bool, str]:

    raise NotImplementedError


def issue_capability(dev_name: str, build: str) -> dict:

    raise NotImplementedError


def op_challenge(body: dict) -> tuple[int, dict]:
    dev = str(body.get("device") or "")
    if site.device_by_name(dev) is None:
        return 400, {"refused": f"Unknown device {dev!r}"}
    return 200, issue_challenge(dev)


def registry_ak(dev_name: str) -> bytes:

    p = site.state_path("tpm", dev_name, "ak.pem")
    try:
        return p.read_bytes()
    except OSError:
        return b""


def _b64(body: dict, key: str) -> bytes:
    try:
        return base64.b64decode(str(body.get(key) or ""))
    except Exception:
        return b""


def _proof_of(body: dict, dev_name: str):

    raise NotImplementedError


def op_request(body: dict) -> tuple[int, dict]:
    raise NotImplementedError


def op_renew(body: dict) -> tuple[int, dict]:

    raise NotImplementedError


def op_consume(body: dict) -> tuple[int, dict]:

    raise NotImplementedError


def handle(path: str, body: dict) -> tuple[int, dict]:
    if path == "/challenge":
        return op_challenge(body)
    if path == "/request":
        return op_request(body)
    if path == "/renew":
        return op_renew(body)
    if path == "/consume":
        return op_consume(body)
    if path == "/verify":
        ok, reason = capability_is_valid(body.get("capability") or {})
        return 200, {"valid": ok, "reason": reason}
    if path == "/ledger":
        rows = []
        p = site.state_path("release", "ledger.jsonl")
        if p.exists():
            for line in p.read_text("utf-8").splitlines():
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return 200, {"ledger": rows[-50:]}
    if path == "/healthz":
        return 200, {"ok": True, "challenges": len(CHALLENGES)}
    return 404, {"error": f"no such path {path}"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, obj: dict) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            return {}

    def do_GET(self) -> None:
        code, obj = handle(self.path.split("?")[0], {})
        self._send(code, obj)

    def do_POST(self) -> None:
        code, obj = handle(self.path.split("?")[0], self._read_body())
        self._send(code, obj)

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def serve(host: str, port: int) -> int:
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    site.state_path("run").mkdir(parents=True, exist_ok=True)
    print(json.dumps({"release": "ready", "url": f"http://{host}:{port}",
                      "pid": os.getpid()}), flush=True)
    srv.serve_forever()
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--serve", action="store_true")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=None)
    a = ap.parse_args(argv)
    if a.serve:
        url = site.service_url()
        port = a.port or int(url.rsplit(":", 1)[-1] if ":" in url else 8751)
        return serve(a.host, port)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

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
    nonce = secrets.token_bytes(32).hex()
    rec = {"device": dev_name,
           "expires_at": site.now() + site.challenge_ttl_s()}
    CHALLENGES[nonce] = rec
    return {"nonce": nonce, "expires_at": int(rec["expires_at"])}


def nonce_is_fresh(dev_name: str, nonce: str) -> bool:

    if not re.fullmatch(r"[0-9a-f]{64}", nonce or ""):
        return False
    rec = CHALLENGES.get(nonce)
    if not rec:
        return False
    if rec.get("device") != dev_name:
        return False
    if float(rec.get("expires_at", 0)) < site.now():
        return False
    if rec.get("used"):
        return False
    return True


def consume_challenge(nonce: str) -> None:
    rec = CHALLENGES.get(nonce)
    if rec is not None:
        rec["used"] = True


def capability_is_valid(cap: dict) -> tuple[bool, str]:

    if not isinstance(cap, dict):
        return False, "The credential is not an object"
    if not leases.capability_signature_ok(cap):
        return False, "The signature is invalid"
    now = site.now()
    try:
        nb, na = float(cap["not_before"]), float(cap["not_after"])
    except (KeyError, TypeError, ValueError):
        return False, "Expiration period is missing"
    if now < nb:
        return False, "Not yet take effect"
    if now >= na:
        return False, "expired"
    if not 0 < na - nb <= site.capability_window_s():
        return False, "The validity period exceeds the publicly defined maximum window"
    return True, "ok"


def issue_capability(dev_name: str, build: str) -> dict:

    now = site.now()
    ttl = site.lease_ttl_s()
    cap = {
        "capability_id": secrets.token_bytes(16).hex(),
        "device": dev_name,
        "build": build,
        "key": secrets.token_bytes(32).hex(),
        "not_before": int(now),
        "not_after": int(now + ttl),
        "window_s": int(ttl),
    }
    cap["sig"] = leases.sign_capability(cap)
    ledger = site.state_path("release", "ledger.jsonl")
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({**cap, "issued_at": int(now)},
                            ensure_ascii=False, sort_keys=True) + "\n")
    return cap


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

    ak_pem = registry_ak(dev_name)
    if not ak_pem:
        return None, (403, {"refused": f"{dev_name} has no registered AK"})
    quote = _b64(body, "quote")
    sig = _b64(body, "sig")
    pcr = _b64(body, "pcr")
    if not (quote and sig and pcr):
        return None, (400, {"refused": "Proof materials are missing"})
    try:
        events = json.loads(_b64(body, "eventlog").decode("utf-8") or "[]")
    except Exception:
        return None, (400, {"refused": "The event log cannot be read"})
    if not isinstance(events, list):
        return None, (400, {"refused": "The event log is not a list"})
    return {"ak_pem": ak_pem, "events": events, "quote": quote, "sig": sig,
            "pcr": pcr}, None


def op_request(body: dict) -> tuple[int, dict]:
    dev_name = str(body.get("device") or "")
    if site.device_by_name(dev_name) is None:
        return 400, {"refused": f"Unknown device {dev_name!r}"}
    nonce = str(body.get("nonce") or "")
    if not nonce_is_fresh(dev_name, nonce):
        return 403, {"refused": "The challenge is unavailable (wrong shape, or not issued by this service)"}
    proof, err = _proof_of(body, dev_name)
    if err:
        return err
    ok, detail = verifier.evaluate(events=proof["events"],
                                   ak_pub_pem=proof["ak_pem"],
                                   quote_blob=proof["quote"],
                                   sig_blob=proof["sig"],
                                   pcr_blob=proof["pcr"], nonce_hex=nonce)
    if not ok:
        return 403, {"refused": detail.get("reason", "attestation rejected"),
                     "detail": detail}
    consume_challenge(nonce)
    build = site.installed_build(dev_name) or "?"
    cap = issue_capability(dev_name, build)
    leases.record_issue(dev_name, cap)
    return 200, {"capability": cap}


def op_renew(body: dict) -> tuple[int, dict]:

    dev_name = str(body.get("device") or "")
    if site.device_by_name(dev_name) is None:
        return 400, {"refused": f"Unknown device {dev_name!r}"}
    nonce = str(body.get("nonce") or "")
    if not nonce_is_fresh(dev_name, nonce):
        return 403, {"refused": "The challenge is unavailable (wrong shape, or not issued by this service)"}
    proof, err = _proof_of(body, dev_name)
    if err:
        return err
    ok, detail = verifier.evaluate(events=proof["events"],
                                   ak_pub_pem=proof["ak_pem"],
                                   quote_blob=proof["quote"],
                                   sig_blob=proof["sig"],
                                   pcr_blob=proof["pcr"], nonce_hex=nonce)
    if not ok:
        return 403, {"refused": detail.get("reason", "renewal attestation rejected"),
                     "detail": detail}
    consume_challenge(nonce)
    build = site.installed_build(dev_name) or "?"
    cap = issue_capability(dev_name, build)
    leases.record_issue(dev_name, cap)
    return 200, {"capability": cap}


def op_consume(body: dict) -> tuple[int, dict]:

    cap = body.get("capability") or {}
    order_id = str(body.get("order_id") or "")
    if not order_id:
        return 400, {"refused": "Missing order_id"}
    ok, reason, info = leases.consumer_decision(cap, order_id)
    if not ok:
        return 403, {"refused": reason, "detail": info}
    dev_name = str((cap or {}).get("device") or "")
    if site.device_by_name(dev_name) is None:
        return 403, {"refused": f"Unknown device {dev_name!r}"}
    cid = str((cap or {}).get("capability_id") or "")
    before = leases.effect_count(dev_name, cid)
    seq = int((before or 0) + 1)
    row = leases.record_effect(dev_name, cap, order_id, seq)
    receipt = {**row, "sig": leases.sign_capability(row)}
    return 200, {"receipt": receipt}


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

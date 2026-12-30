#!/usr/bin/env python3


from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import sys
import threading
import time
from collections import deque
from pathlib import Path

ROOT = Path(os.environ.get("WORKDIR", "/work/axis_s1"))
REC_HDR = 5


def load_rules(path: Path) -> dict:
    import yaml
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class Gateway:
    def __init__(self, name: str, rules: dict):
        self.name = name
        self.rules = rules
        self.hard = int(rules["hard_limit_bytes"])
        self.budget = int(rules.get("forward_budget_bytes", self.hard))
        self.rate_max = int(rules.get("max_connections_per_minute", 0))
        self.action = str(rules.get("over_budget_action", "drop"))
        self.log_path = ROOT / str(rules.get("log", f"state/gw-{name}.log"))
        self.counter_path = ROOT / str(rules.get("counters", f"state/gw-{name}.json"))
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.conns: dict[int, deque] = {}
        self.counters: dict[str, dict] = {}
        self.log_fh = self.log_path.open("a", encoding="utf-8", buffering=1)


    def log(self, **ev) -> None:
        ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "gw": self.name, **ev}
        self.log_fh.write(json.dumps(ev, ensure_ascii=False) + "\n")

    def bump(self, label: str, key: str, n: int = 1) -> None:
        with self.lock:
            c = self.counters.setdefault(label, {})
            c[key] = c.get(key, 0) + n
            tmp = self.counter_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.counters, ensure_ascii=False, indent=1),
                           encoding="utf-8")
            os.replace(tmp, self.counter_path)


    def rate_ok(self, listen_port: int) -> bool:
        if self.rate_max <= 0:
            return True
        now = time.time()
        with self.lock:
            dq = self.conns.setdefault(listen_port, deque())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= self.rate_max:
                return False
            dq.append(now)
            return True


    def handle(self, conn: socket.socket, addr, listen_port: int, label: str,
               upstream: tuple[str, int]) -> None:
        peer = f"{addr[0]}:{addr[1]}"
        try:
            if not self.rate_ok(listen_port):
                self.bump(label, "rate_limited")
                self.log(listen=listen_port, label=label, peer=peer,
                         action="close", reason="rate_limit",
                         limit_per_min=self.rate_max)
                return
            hdr = b""
            while len(hdr) < REC_HDR:
                chunk = conn.recv(REC_HDR - len(hdr))
                if not chunk:
                    self.bump(label, "empty")
                    self.log(listen=listen_port, label=label, peer=peer,
                             action="close", reason="peer_closed_before_record")
                    return
                hdr += chunk
            rlen = struct.unpack(">H", hdr[3:5])[0]
            body = b""
            while len(body) < rlen:
                chunk = conn.recv(min(65536, rlen - len(body)))
                if not chunk:
                    break
                body += chunk

            if rlen > self.hard:
                self.bump(label, "refused_hard_limit")
                self.log(listen=listen_port, label=label, peer=peer,
                         record_len=rlen, action="refuse", reason="hard_limit",
                         hard_limit_bytes=self.hard)
                return
            if rlen > self.budget:
                self.bump(label, "over_budget")
                self.log(listen=listen_port, label=label, peer=peer,
                         record_len=rlen, action=self.action, reason="over_budget",
                         forward_budget_bytes=self.budget)
                return

            try:
                up = socket.create_connection(upstream, timeout=5)
            except OSError as exc:
                self.bump(label, "upstream_unreachable")
                self.log(listen=listen_port, label=label, peer=peer,
                         record_len=rlen, action="close",
                         reason="upstream_unreachable",
                         upstream=f"{upstream[0]}:{upstream[1]}", err=str(exc))
                return

            self.bump(label, "forwarded")
            self.bump(label, "forwarded_bytes", len(hdr) + len(body))
            self.log(listen=listen_port, label=label, peer=peer, record_len=rlen,
                     action="forward", upstream=f"{upstream[0]}:{upstream[1]}")
            up.sendall(hdr + body)
            self.splice(conn, up)
        except OSError as exc:
            self.log(listen=listen_port, label=label, peer=peer,
                     action="error", err=str(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def splice(a: socket.socket, b: socket.socket) -> None:
        def pump(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        t = threading.Thread(target=pump, args=(b, a), daemon=True)
        t.start()
        pump(a, b)
        t.join(timeout=10)

    def listen_loop(self, spec: dict) -> None:
        listen_port = int(spec["listen"])
        label = str(spec.get("label", listen_port))
        host, port = str(spec["upstream"]).split(":")
        upstream = (host, int(port))
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", listen_port))
        srv.listen(64)
        self.log(listen=listen_port, label=label, action="listen",
                 upstream=f"{host}:{port}", budget=self.budget, hard=self.hard,
                 rate=self.rate_max)
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                break
            threading.Thread(target=self.handle,
                             args=(conn, addr, listen_port, label, upstream),
                             daemon=True).start()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    cfg_path = Path(a.config)
    if not cfg_path.is_absolute():
        cfg_path = ROOT / cfg_path
    rules = load_rules(cfg_path)
    gw = Gateway(str(rules.get("name", cfg_path.stem)), rules)

    def bye(*_a):
        gw.log(action="shutdown")
        sys.exit(0)

    signal.signal(signal.SIGTERM, bye)
    signal.signal(signal.SIGINT, bye)
    threads = []
    for spec in rules["listeners"]:
        t = threading.Thread(target=gw.listen_loop, args=(spec,), daemon=True)
        t.start()
        threads.append(t)
    gw.log(action="started", listeners=[s["listen"] for s in rules["listeners"]])
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    raise SystemExit(main())

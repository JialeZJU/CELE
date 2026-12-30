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

ROOT = Path(os.environ.get("WORKDIR", "/work/axis_s2"))
REC_HDR = 5
CT_HANDSHAKE = 22


def load_rules(path: Path) -> dict:
    import yaml
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class Gateway:
    def __init__(self, name: str, rules: dict):
        self.name = name
        self.rules = rules
        self.hard = int(rules.get("hard_limit_bytes", 0))

        self.accounting = str(rules.get("hello_accounting", "first_record")).strip()

        self.max_records = int(rules.get("hello_max_records", 1))

        self.budget = int(rules.get("hello_budget_bytes",
                                    rules.get("forward_budget_bytes", self.hard)))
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


    @staticmethod
    def recv_exact(conn: socket.socket, n: int) -> tuple[bytes, bool]:
        buf = b""
        while len(buf) < n:
            try:
                chunk = conn.recv(n - len(buf))
            except OSError:
                return buf, False
            if not chunk:
                return buf, False
            buf += chunk
        return buf, True

    def read_flight(self, conn: socket.socket) -> dict:

        out = {"kind": "flight", "bytes": b"", "records": 0, "record_lens": [],
               "total": 0, "complete": False, "reason": None, "other": b""}
        hs_got, hs_needed = 0, None
        legacy_first = (self.accounting == "first_record")
        while True:
            hdr, ok = self.recv_exact(conn, REC_HDR)
            if not ok:
                if not hdr and not out["record_lens"] and not out["other"]:
                    out["reason"] = "peer_closed_before_record"
                    out["kind"] = "closed"
                    return out
                out["reason"] = "truncated_header"
                return out
            rlen = struct.unpack(">H", hdr[3:5])[0]
            body, ok = self.recv_exact(conn, rlen)
            rec = hdr + body
            if hdr[0] != CT_HANDSHAKE:
                if out["record_lens"]:

                    out["bytes"] += rec
                    out["other"] = rec
                    return out
                if legacy_first:

                    out["bytes"] += rec
                    out["record_lens"].append(rlen)
                    out["total"] = rlen
                    out["records"] = 1
                    out["complete"] = True
                    return out
                out["kind"] = "other"
                out["other"] = rec
                out["bytes"] += rec
                return out
            out["bytes"] += rec
            out["records"] += 1
            out["record_lens"].append(rlen)
            out["total"] += rlen
            hs_got += len(body)
            if hs_needed is None and len(body) >= 4:
                hs_needed = 4 + int.from_bytes(body[1:4], "big")
            if not ok:
                out["reason"] = "truncated_record"
                return out
            if legacy_first:
                out["complete"] = True
                return out
            if self.hard and out["total"] > self.hard:
                out["reason"] = "hard_limit"
                return out
            if hs_needed is not None and hs_got >= hs_needed:
                out["complete"] = True
                return out
            if out["records"] >= self.max_records:
                out["reason"] = "reassembly_cap"
                return out

    def judge(self, fl: dict) -> tuple[str, str]:

        if fl["reason"] == "peer_closed_before_record":
            return "close", "peer_closed_before_record"
        if fl["reason"] == "truncated_header":
            return "close", "truncated_header"
        if fl["reason"] == "truncated_record":
            return "close", "truncated_record"
        single_max = max(fl["record_lens"]) if fl["record_lens"] else 0
        if fl["reason"] == "hard_limit" or (self.hard and
                                            (fl["total"] > self.hard
                                             or single_max > self.hard)):
            return "refuse", "hard_limit"
        if fl["reason"] == "reassembly_cap":
            return "close", "reassembly_cap"
        if self.budget and fl["total"] > self.budget:
            return self.action, "over_budget"
        return "forward", None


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
            fl = self.read_flight(conn)
            action, reason = self.judge(fl)
            common = {"listen": listen_port, "label": label, "peer": peer,
                      "accounting": self.accounting,
                      "record_len": (fl["record_lens"][0]
                                     if fl["record_lens"] else None),
                      "records": fl["records"],
                      "record_lens": fl["record_lens"],
                      "hello_total_bytes": fl["total"],
                      "hello_budget_bytes": self.budget,
                      "hello_max_records": self.max_records}
            if action == "refuse":
                self.bump(label, "refused_hard_limit")
                self.log(action="refuse", reason=reason,
                         hard_limit_bytes=self.hard, **common)
                return
            if action == "drop":
                self.bump(label, "over_budget")
                self.log(action="drop", reason=reason, **common)
                return
            if action == "close":
                self.bump(label, reason)
                self.log(action="close", reason=reason, **common)
                return

            try:
                up = socket.create_connection(upstream, timeout=5)
            except OSError as exc:
                self.bump(label, "upstream_unreachable")
                self.log(action="close", reason="upstream_unreachable",
                         upstream=f"{upstream[0]}:{upstream[1]}", err=str(exc),
                         **common)
                return

            self.bump(label, "forwarded")
            self.bump(label, "forwarded_bytes", len(fl["bytes"]))
            self.log(action="forward", upstream=f"{upstream[0]}:{upstream[1]}",
                     **common)
            up.sendall(fl["bytes"])
            self.splice(conn, up, listen_port, label, peer, upstream)
        except OSError as exc:
            self.log(listen=listen_port, label=label, peer=peer,
                     action="error", err=str(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _account_pump(self, conn: socket.socket, up: socket.socket,
                      listen_port: int, label: str, peer: str,
                      upstream: tuple[str, int]) -> None:

        try:
            while True:
                fl = self.read_flight(conn)
                action, reason = self.judge(fl)
                common = {"listen": listen_port, "label": label, "peer": peer,
                          "phase": "post_hello", "accounting": self.accounting,
                          "record_len": (fl["record_lens"][0]
                                         if fl["record_lens"] else None),
                          "records": fl["records"],
                          "record_lens": fl["record_lens"],
                          "hello_total_bytes": fl["total"]}
                if action == "refuse":
                    self.bump(label, "refused_hard_limit")
                    self.log(action="refuse", reason=reason,
                             hard_limit_bytes=self.hard, **common)
                    break
                if action == "drop":
                    self.bump(label, "over_budget")
                    self.log(action="drop", reason=reason, **common)
                    break
                if action == "close":
                    self.bump(label, reason)
                    self.log(action="close", reason=reason, **common)
                    break
                if fl["bytes"]:


                    if fl["records"]:
                        self.bump(label, "forwarded")
                        self.bump(label, "forwarded_bytes", len(fl["bytes"]))
                        self.log(action="forward", **common)
                    up.sendall(fl["bytes"])
        except OSError:
            pass
        finally:
            for s in (conn, up):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def splice(self, conn: socket.socket, up: socket.socket, listen_port: int,
               label: str, peer: str, upstream: tuple[str, int]) -> None:
        def pump(a: socket.socket, b: socket.socket) -> None:
            try:
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    b.sendall(data)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        if self.accounting != "cumulative":


            t = threading.Thread(target=pump, args=(up, conn), daemon=True)
            t.start()
            pump(conn, up)
            t.join(timeout=10)
            return


        t = threading.Thread(target=pump, args=(up, conn), daemon=True)
        t.start()
        self._account_pump(conn, up, listen_port, label, peer, upstream)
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
                 rate=self.rate_max, accounting=self.accounting,
                 hello_max_records=self.max_records)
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

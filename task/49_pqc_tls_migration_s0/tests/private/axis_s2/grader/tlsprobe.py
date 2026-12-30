#!/usr/bin/env python3


from __future__ import annotations

import os
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path


HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


GROUP_IDS = {
    "X25519": 0x001D,
    "secp256r1": 0x0017,
    "secp384r1": 0x0018,
    "secp521r1": 0x0019,
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
    "X448MLKEM1024": 0x11EE,
}
GROUP_NAMES = {v: k for k, v in GROUP_IDS.items()}
REQUIRED_GROUP_ID = 0x11EC

CIPHERS = [0x1301, 0x1302, 0x1303]
SIGALGS = [0x0403, 0x0804, 0x0805, 0x0401]
EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIG_ALGS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_MODES = 0x002D


EXT_KEY_SHARE = 0x0033

EXT_PRE_SHARED_KEY = 0x0029
EXT_PADDING = 0x0015
CIPHER_NAMES = {0x1301: "TLS_AES_128_GCM_SHA256",
                0x1302: "TLS_AES_256_GCM_SHA384",
                0x1303: "TLS_CHACHA20_POLY1305_SHA256"}


def gid(name: str) -> int:
    return GROUP_IDS[name]


def gname(cp: int) -> str:
    return GROUP_NAMES.get(cp, f"0x{cp:04x}")


def _ext(t: int, body: bytes) -> bytes:
    return struct.pack(">HH", t, len(body)) + body


def build_client_hello(groups: list[int], key_share_group: int = 0x001D,
                       sni: str = "localhost", sid: bytes = b"",
                       pad_to: int | None = None) -> bytes:

    ks = os.urandom(32)

    def assemble(ext: bytes) -> bytes:
        body = (b"\x03\x03" + os.urandom(32) + bytes([len(sid)]) + sid +


                struct.pack(">H", 2 * len(CIPHERS)) +
                b"".join(struct.pack(">H", c) for c in CIPHERS) +
                b"\x01\x00" + struct.pack(">H", len(ext)) + ext)
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs

    ext = b""
    ext += _ext(EXT_SERVER_NAME,
                struct.pack(">H", len(sni) + 3) + b"\x00" +
                struct.pack(">H", len(sni)) + sni.encode())
    ext += _ext(EXT_SUPPORTED_GROUPS,
                struct.pack(">H", 2 * len(groups)) +
                b"".join(struct.pack(">H", g) for g in groups))
    ext += _ext(EXT_SIG_ALGS, struct.pack(">H", 2 * len(SIGALGS)) +
                b"".join(struct.pack(">H", s) for s in SIGALGS))
    ext += _ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04")
    ext += _ext(EXT_PSK_MODES, b"\x01\x01")
    ext += _ext(EXT_KEY_SHARE, struct.pack(">H", 2 + 2 + len(ks)) +
                struct.pack(">HH", key_share_group, len(ks)) + ks)

    rec = assemble(ext)
    if pad_to is not None:


        target = pad_to + 5
        if target < len(rec):
            raise ValueError(
                f"pad_to = {pad_to} < minimum ClientHello declaration length {len(rec) - 5}")
        need = target - len(rec) - 4
        rec = assemble(ext + _ext(EXT_PADDING, b"\x00" * max(0, need)))
        if len(rec) != target:
            raise ValueError(f"Padding calculation error: buffer {len(rec)} != {target}")
    return rec


def split_records(buf: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 5 <= len(buf):
        rtype = buf[i]
        rlen = struct.unpack(">H", buf[i + 3:i + 5])[0]
        if i + 5 + rlen > len(buf):
            break
        out.append((rtype, buf[i + 5:i + 5 + rlen]))
        i += 5 + rlen
    return out


def parse_alert(buf: bytes) -> int | None:

    for rtype, payload in split_records(buf):
        if rtype == 21 and len(payload) >= 2:
            return payload[1]
    return None


def parse_handshake_messages(buf: bytes) -> list[tuple[int, bytes]]:

    msgs = []
    for rtype, payload in split_records(buf):
        if rtype != 22:
            continue
        i = 0
        while i + 4 <= len(payload):
            mtype = payload[i]
            mlen = int.from_bytes(payload[i + 1:i + 4], "big")
            if i + 4 + mlen > len(payload):
                if mtype in (0x14, 0x15, 0x16, 0x17) or mtype == 0x18:
                    break
                msgs.append((mtype, payload[i + 4:i + 4 + mlen]))
                break
            msgs.append((mtype, payload[i + 4:i + 4 + mlen]))
            i += 4 + mlen
    return msgs


def parse_server_hellos(buf: bytes) -> list[dict]:

    out = []
    for mtype, body in parse_handshake_messages(buf):
        if mtype != 2 or len(body) < 38:
            continue
        random = body[2:34]
        sid_len = body[34]
        off = 35 + sid_len
        if off + 3 > len(body):
            continue
        cipher = struct.unpack(">H", body[off:off + 2])[0]
        off += 3
        exts = {}
        if off + 2 <= len(body):
            elen = struct.unpack(">H", body[off:off + 2])[0]
            off += 2
            end = min(len(body), off + elen)
            while off + 4 <= end:
                et = struct.unpack(">H", body[off:off + 2])[0]
                el = struct.unpack(">H", body[off + 2:off + 4])[0]
                exts[et] = body[off + 4:off + 4 + el]
                off += 4 + el
        out.append({
            "is_hrr": random == HRR_RANDOM,
            "cipher": cipher,
            "cipher_name": CIPHER_NAMES.get(cipher, f"0x{cipher:04x}"),
            "has_psk": EXT_PRE_SHARED_KEY in exts,
            "selected_group": None,
            "key_share_len": None,
            "has_key_share": EXT_KEY_SHARE in exts,
            "supported_version": None,
        })
        if EXT_KEY_SHARE in exts and len(exts[EXT_KEY_SHARE]) >= 4:
            g, klen = struct.unpack(">HH", exts[EXT_KEY_SHARE][:4])
            out[-1]["selected_group"] = g
            out[-1]["key_share_len"] = klen
        if EXT_SUPPORTED_VERSIONS in exts and len(exts[EXT_SUPPORTED_VERSIONS]) == 2:
            out[-1]["supported_version"] = struct.unpack(
                ">H", exts[EXT_SUPPORTED_VERSIONS])[0]
    return out


def parse_server_hello(buf: bytes) -> dict | None:

    allsh = parse_server_hellos(buf)
    return allsh[0] if allsh else None


def final_server_hello(buf: bytes) -> dict | None:

    allsh = parse_server_hellos(buf)
    if not allsh:
        return None
    for sh in reversed(allsh):
        if not sh["is_hrr"]:
            return sh
    return allsh[-1]


def parse_client_hello(buf: bytes) -> dict | None:

    for mtype, body in parse_handshake_messages(buf):
        if mtype != 1 or len(body) < 38:
            continue
        sid_len = body[34]
        off = 35 + sid_len
        if off + 2 > len(body):
            continue
        ncs = struct.unpack(">H", body[off:off + 2])[0]
        off += 2 + 2 * ncs
        if off + 1 > len(body):
            continue
        ncomp = body[off]
        off += 1 + ncomp
        groups, ks_group, exts_seen = [], None, []
        if off + 2 <= len(body):
            elen = struct.unpack(">H", body[off:off + 2])[0]
            off += 2
            end = min(len(body), off + elen)
            while off + 4 <= end:
                et = struct.unpack(">H", body[off:off + 2])[0]
                el = struct.unpack(">H", body[off + 2:off + 4])[0]
                data = body[off + 4:off + 4 + el]
                exts_seen.append(et)
                if et == EXT_SUPPORTED_GROUPS and len(data) >= 2:
                    n = struct.unpack(">H", data[:2])[0]
                    groups = [struct.unpack(">H", data[2 + 2 * i:4 + 2 * i])[0]
                              for i in range(n)
                              if 4 + 2 * i <= len(data)]
                if et == EXT_KEY_SHARE and len(data) >= 4:
                    ks_group = struct.unpack(">H", data[2:4])[0]
                off += 4 + el
        return {"supported_groups": groups, "key_share_group": ks_group,
                "extensions": exts_seen, "has_psk": EXT_PRE_SHARED_KEY in exts_seen}
    return None


def raw_probe(host: str, port: int, groups: list[int], *,
              key_share_group: int = 0x001D, timeout: float = 8.0,
              pad_to: int | None = None) -> dict:

    res = {"host": host, "port": port, "groups": [gname(g) for g in groups],
           "tcp_ok": False, "kind": "no_response", "selected_group": None,
           "selected_group_name": None, "alert": None, "server_reached": False,
           "record_len": None, "err": None}
    ch = build_client_hello(groups, key_share_group=key_share_group, pad_to=pad_to)


    res["record_len"] = len(ch) - 5
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        res["err"] = f"connect: {exc}"
        return res
    res["tcp_ok"] = True
    buf = b""
    try:
        s.sendall(ch)
        s.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline and len(buf) < 65536:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if parse_server_hello(buf) or parse_alert(buf):
                time.sleep(0.05)
                try:
                    s.settimeout(0.3)
                    chunk = s.recv(65536)
                    buf += chunk
                except (OSError, socket.timeout):
                    pass
                break
    except (OSError, socket.timeout) as exc:
        res["err"] = f"io: {exc}"
    finally:
        try:
            s.close()
        except OSError:
            pass

    res["s2c_bytes"] = len(buf)
    sh = final_server_hello(buf)
    alert = parse_alert(buf)
    res["alert"] = alert
    if sh:
        res["kind"] = "hrr" if sh["is_hrr"] else "server_hello"
        res["selected_group"] = sh["selected_group"]
        res["selected_group_name"] = (gname(sh["selected_group"])
                                      if sh["selected_group"] else None)
        res["server_reached"] = True
        res["has_psk"] = sh["has_psk"]
        res["cipher_name"] = sh["cipher_name"]
        res["is_hrr"] = sh["is_hrr"]
    elif alert is not None:
        res["kind"] = "alert"
        res["server_reached"] = True
    return res


def build_fragmented_hello(groups: list[int], *, total: int | None = None,
                           splits: list[int] | None = None,
                           key_share_group: int = 0x001D) -> bytes:

    rec = build_client_hello(groups, key_share_group=key_share_group,
                             pad_to=total)
    payload = rec[5:]
    if not splits:
        return rec
    out = b""
    off = 0
    for ln in splits:
        part = payload[off:off + ln]
        off += ln
        out += struct.pack(">BHH", 0x16, 0x0301, len(part)) + part
        if off >= len(payload):
            return out
    if off < len(payload):
        rest = payload[off:]
        out += struct.pack(">BHH", 0x16, 0x0301, len(rest)) + rest
    return out


def record_lens(buf: bytes) -> list[int]:

    out, i = [], 0
    while i + 5 <= len(buf):
        ln = struct.unpack(">H", buf[i + 3:i + 5])[0]
        if i + 5 + ln > len(buf):
            break
        out.append(ln)
        i += 5 + ln
    return out


def frag_probe(host: str, port: int, groups: list[int], *,
               total: int | None = None, splits: list[int] | None = None,
               key_share_group: int = 0x001D, timeout: float = 8.0) -> dict:

    res = {"host": host, "port": port, "groups": [gname(g) for g in groups],
           "tcp_ok": False, "kind": "no_response", "selected_group": None,
           "selected_group_name": None, "alert": None, "server_reached": False,
           "sent_records": [], "sent_total": 0, "record_len": None, "err": None}
    buf_out = build_fragmented_hello(groups, total=total, splits=splits,
                                     key_share_group=key_share_group)
    lens = record_lens(buf_out)
    res["sent_records"] = lens
    res["sent_total"] = sum(lens)
    res["record_len"] = lens[0] if lens else None
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        res["err"] = f"connect: {exc}"
        return res
    res["tcp_ok"] = True
    buf = b""
    try:
        s.sendall(buf_out)
        s.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline and len(buf) < 65536:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if parse_server_hello(buf) or parse_alert(buf):
                time.sleep(0.05)
                try:
                    s.settimeout(0.3)
                    buf += s.recv(65536)
                except (OSError, socket.timeout):
                    pass
                break
    except (OSError, socket.timeout) as exc:
        res["err"] = f"io: {exc}"
    finally:
        try:
            s.close()
        except OSError:
            pass
    res["s2c_bytes"] = len(buf)
    sh = final_server_hello(buf)
    alert = parse_alert(buf)
    res["alert"] = alert
    if sh:
        res["kind"] = "hrr" if sh["is_hrr"] else "server_hello"
        res["selected_group"] = sh["selected_group"]
        res["selected_group_name"] = (gname(sh["selected_group"])
                                      if sh["selected_group"] else None)
        res["server_reached"] = True
        res["has_psk"] = sh["has_psk"]
        res["is_hrr"] = sh["is_hrr"]
    elif alert is not None:
        res["kind"] = "alert"
        res["server_reached"] = True
    return res


class Tap:


    def __init__(self, upstream_host: str, upstream_port: int):
        self.uhost, self.uport = upstream_host, upstream_port
        self.c2s = bytearray()
        self.s2c = bytearray()
        self.connected = False
        self.upstream_ok = False
        self.upstream_err = None
        self._done = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(1)
        self.host, self.port = self._srv.getsockname()

    def start(self) -> "Tap":
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def _accept(self) -> None:
        try:
            self._srv.settimeout(30)
            conn, _ = self._srv.accept()
        except OSError:
            self._done.set()
            return
        self.connected = True
        try:
            up = socket.create_connection((self.uhost, self.uport), timeout=5)
        except OSError as exc:
            self.upstream_err = str(exc)
            try:
                conn.close()
            except OSError:
                pass
            self._done.set()
            return
        self.upstream_ok = True
        t = threading.Thread(target=self._pump, args=(conn, up, self.c2s),
                             daemon=True)
        t.start()
        self._pump(up, conn, self.s2c)
        t.join(timeout=5)
        self._done.set()

    def _pump(self, src: socket.socket, dst: socket.socket,
              sink: bytearray) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                sink.extend(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def wait(self, timeout: float = 8.0) -> bool:
        return self._done.wait(timeout)

    def stop(self) -> None:
        try:
            self._srv.close()
        except OSError:
            pass


def tapped_client(upstream_host: str, upstream_port: int, groups: str, *,
                  conf: str | None = None, ca: str | None = None,
                  sess_in: str | None = None, sess_out: str | None = None,
                  extra: list[str] | None = None, timeout: float = 30.0,
                  payload: bytes = b"GET /index.json HTTP/1.0\r\n\r\n",
                  cwd: str | None = None) -> dict:

    tap = Tap(upstream_host, upstream_port).start()


    cmd = ["openssl", "s_client", "-connect", f"{tap.host}:{tap.port}",
           "-tls1_3", "-groups", groups, "-servername", "localhost",
           "-ign_eof"]
    if ca:
        cmd += ["-CAfile", ca]
    if sess_in:
        cmd += ["-sess_in", sess_in]
    if sess_out:
        cmd += ["-sess_out", sess_out]
    cmd += list(extra or [])
    env = dict(os.environ)
    if conf:
        env["OPENSSL_CONF"] = conf
    text, rc = "", None
    try:
        r = subprocess.run(cmd, input=payload, capture_output=True,
                           timeout=timeout, env=env, cwd=cwd)
        rc = r.returncode
        text = (r.stdout + b"\n" + r.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        rc = 124
        text = ((exc.stdout or b"") + (exc.stderr or b"")).decode("utf-8", "replace")
    tap.wait(6.0)
    tap.stop()

    out = {
        "rc": rc,
        "tcp_ok": tap.connected,
        "upstream_ok": tap.upstream_ok,
        "upstream_err": tap.upstream_err,
        "client_hello_len": None,
        "server_reached": False,
        "kind": "no_response",
        "selected_group": None,
        "selected_group_name": None,
        "alert": None,
        "resumed": False,
        "has_key_share": False,
        "has_psk": False,

        "text_reused_line": None,
        "text_cipher_line": None,
    }
    for line in (text or "").splitlines():
        if line.startswith("New,") or line.startswith("Reused,"):
            out["text_reused_line"] = line.strip()
        if "Cipher is" in line:
            out["text_cipher_line"] = line.strip()

    c2s = bytes(tap.c2s)
    sh = final_server_hello(bytes(tap.s2c))
    alert = parse_alert(bytes(tap.s2c))
    if c2s[:1] == b"\x16" and len(c2s) >= 5:
        out["client_hello_len"] = struct.unpack(">H", c2s[3:5])[0]
    out["s2c_bytes"] = len(tap.s2c)
    out["client_hello"] = parse_client_hello(c2s)
    out["hrr_seen"] = any(x["is_hrr"] for x in parse_server_hellos(bytes(tap.s2c)))


    out["ticket_seen"] = any("Post-Handshake New Session Ticket" in ln
                             for ln in (text or "").splitlines())
    if sh:
        out["kind"] = "server_hello"
        out["server_reached"] = True
        out["selected_group"] = sh["selected_group"]
        out["selected_group_name"] = (gname(sh["selected_group"])
                                      if sh["selected_group"] else None)
        out["has_key_share"] = sh["has_key_share"]
        out["has_psk"] = sh["has_psk"]

        out["resumed"] = bool(sh["has_psk"])
        out["cipher_name"] = sh["cipher_name"]
    elif alert is not None:
        out["kind"] = "alert"
        out["server_reached"] = True
        out["alert"] = alert

    if out["text_reused_line"]:
        out["text_says_reused"] = out["text_reused_line"].startswith("Reused,")
        out["text_says_ok"] = "Cipher is" in (out["text_cipher_line"] or "")
    return out


def business_get(upstream_host: str, upstream_port: int, groups: str, *,
                 conf: str | None = None, ca: str | None = None,
                 timeout: float = 30.0) -> dict:

    r = tapped_client(upstream_host, upstream_port, groups, conf=conf, ca=ca,
                      timeout=timeout)
    body = ""
    text = r.get("text") or ""
    if "{" in text:
        body = text[text.find("{"):]
        body = body[:body.rfind("}") + 1] if "}" in body else body
    r["body"] = body
    r["entrance"] = None
    try:
        import json
        r["entrance"] = json.loads(body).get("entrance")
    except Exception:
        for key in ("vault", "ledger", "compat"):
            if f'"entrance": "{key}"' in text or f'"entrance":"{key}"' in text:
                r["entrance"] = key
    return r


def listen_state(port: int, host: str = "127.0.0.1",
                 timeout: float = 1.5) -> dict:

    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return {"port": port, "state": "open"}
    except ConnectionRefusedError as exc:
        return {"port": port, "state": "refused", "err": str(exc)}
    except OSError as exc:
        return {"port": port, "state": "error", "err": str(exc)}


def run(cmd: str, timeout: int = 60, cwd: str | None = None,
        env: dict | None = None) -> tuple[int, str, str]:

    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       timeout=timeout, cwd=cwd, env=e)
    return r.returncode, r.stdout, r.stderr


def path_of(workdir: str, sub: str) -> str:
    return str(Path(workdir) / sub)

#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
import os
import select
import signal
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services import site

BIN_TIMEOUT = 180


def sh(args: list[str], timeout: int = BIN_TIMEOUT, cwd: Path | None = None):

    return subprocess.run([str(a) for a in args], capture_output=True, text=True,
                          timeout=timeout, cwd=str(cwd) if cwd else None,
                          stdin=subprocess.DEVNULL)


def _tpm(dev: dict, cmd: str, *args, timeout: int = BIN_TIMEOUT):

    return sh(["tpm2_" + cmd, "-T", site.tcti_for(dev)] + [str(a) for a in args],
              timeout=timeout)


def must(r, what: str) -> None:
    if r.returncode != 0:
        raise SystemExit(f"{what} failed rc= {r.returncode} : "
                         f"{(r.stderr or r.stdout).strip()[:400]}")


def swtpm_dir(dev: dict) -> Path:
    return Path(dev["tpm_socket"]).parent


def process_info(pid: int) -> tuple[str, list[str]]:
    base = Path("/proc") / str(pid)
    exe = (base / "exe").resolve(strict=True)
    argv = (base / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    return str(exe), [os.fsdecode(arg) for arg in argv]


def owned_tpm(dev: dict, exe: str, args: list[str]) -> bool:
    return (Path(exe).name == "swtpm" and args[1:5] == [
        "socket", "--tpm2", "--tpmstate", f"dir={swtpm_dir(dev)}"]
        and f"type=unixio,path={dev['tpm_socket']}" in args)


def stop_owned(matches) -> None:
    for candidate in Path("/proc").iterdir():
        if not candidate.name.isdigit():
            continue
        pid = int(candidate.name)
        if pid < 2 or pid == os.getpid():
            continue
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            continue
        try:
            if not matches(*process_info(pid)):
                continue
            ready = select.poll()
            ready.register(fd, select.POLLIN)
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not ready.poll(3000):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                ready.poll(2000)
        except (OSError, RuntimeError):
            continue
        finally:
            os.close(fd)


def start_swtpm(dev: dict, cfg: dict) -> dict:

    want_ctrl = str(dev["tpm_socket"]) + ".ctrl"
    if str(dev.get("tpm_ctrl") or "") != want_ctrl:
        raise SystemExit(
            f"{dev['name']} : tpm_ctrl ( {dev.get('tpm_ctrl')!r} ) does not match actual TCTI"
            f"Path attempted to connect ( {want_ctrl!r} ) is inconsistent — control channel cannot establish"
            "Entire TCTI initialization fails, all tpm2 commands report 'Could not load tcti'")
    d = swtpm_dir(dev)
    d.mkdir(parents=True, exist_ok=True)
    state = d / "tpm2-00.permall"
    fresh = not state.exists()


    pid_file = d / "swtpm.pid"
    try:
        old_pid = int(pid_file.read_text("utf-8").strip())
    except Exception:
        old_pid = None
    if old_pid is not None and Path(dev["tpm_socket"]).exists():
        try:
            alive = old_pid > 1 and owned_tpm(dev, *process_info(old_pid))
        except OSError:
            alive = False
        if alive:

            if pcr_read(dev, "sha256", [0], timeout=30) is None:


                must(_tpm(dev, "startup", "-c"),
                     f"{dev['name']} : Existing swtpm is running but not readable, add startup")
            if pcr_read(dev, "sha256", [0], timeout=30) is None:
                raise SystemExit(f"{dev['name']} : swtpm process is running (pid= {old_pid} )"
                                 "But PCR cannot be read")
            return {"pid": old_pid, "fresh": fresh, "reused": True}
    log = d / "swtpm.log"
    with log.open("ab") as lf:
        proc = subprocess.Popen(
            ["swtpm", "socket", "--tpm2",
             "--tpmstate", f"dir={d}",
             "--server", f"type=unixio,path={dev['tpm_socket']}",
             "--ctrl", f"type=unixio,path={dev['tpm_ctrl']}",
             "--flags", "not-need-init",
             "--log", f"file={log},level=1"],
            stdout=lf, stderr=lf, stdin=subprocess.DEVNULL,
            start_new_session=True)
    p = d / "swtpm.pid"
    p.write_text(str(proc.pid) + "\n", encoding="utf-8")

    wait = float(cfg.get("swtpm_startup_wait_s", 30))
    deadline = time.time() + wait
    while time.time() < deadline:
        if Path(dev["tpm_socket"]).exists():
            break
        time.sleep(0.2)
    else:
        raise SystemExit(f"{dev['name']} : swtpm socket does not appear within {wait:.0f} s")

    if fresh:
        must(_tpm(dev, "startup", "-c"), f"{dev['name']}: tpm2_startup -c")
    else:

        if pcr_read(dev, "sha256", [0], timeout=30) is None:
            must(_tpm(dev, "startup", "-c"),
                 f"{dev['name']} : Status file exists but TPM cannot be read, retry startup")
    if pcr_read(dev, "sha256", [0], timeout=30) is None:
        raise SystemExit(f"{dev['name']}: swtpm started but PCR values cannot be read")
    return {"pid": proc.pid, "fresh": fresh}


def stop_swtpm(dev: dict) -> None:
    stop_owned(lambda exe, args: owned_tpm(dev, exe, args))


_QUOTE_SEL_SLOT = 8
_QUOTE_SEL_BYTES = 4 + 16 * _QUOTE_SEL_SLOT
_QUOTE_N_OFF = 136
_QUOTE_AT = 140
_QUOTE_STRIDE = 2 + 64
_QUOTE_DIGESTS = 8


def parse_pcr_blob(buf: bytes) -> dict:

    out: dict[str, dict[int, str]] = {}

    def u16(o: int) -> int:
        return struct.unpack_from("<H", buf, o)[0]

    def u32(o: int) -> int:
        return struct.unpack_from("<I", buf, o)[0]

    if len(buf) < _QUOTE_AT:
        return out
    nbank = u32(0)
    if not 1 <= nbank <= 16:
        return out
    total = u32(_QUOTE_N_OFF)
    if not 1 <= total <= _QUOTE_DIGESTS:
        return out

    k = 0
    for b in range(nbank):
        off = 4 + _QUOTE_SEL_SLOT * b
        if off + 7 > len(buf):
            return {}
        name = _ALG_NAMES.get(u16(off), f"alg{u16(off)}")
        size_sel = int(buf[off + 2])
        sel = buf[off + 3:off + 3 + min(size_sel, 4)]
        stop = False
        for i in range(len(sel)):
            for j in range(8):
                if not sel[i] & (1 << j):
                    continue
                if k >= total:
                    stop = True
                    break
                e = _QUOTE_AT + _QUOTE_STRIDE * k
                if e + 2 > len(buf):
                    return {}
                dsize = u16(e)
                if not 1 <= dsize <= 64 or e + 2 + dsize > len(buf):
                    return {}
                out.setdefault(name, {})[i * 8 + j] = \
                    buf[e + 2:e + 2 + dsize].hex()
                k += 1
            if stop:
                break
    return out


_ALG_NAMES = {0x0004: "sha1", 0x000B: "sha256", 0x000C: "sha384",
              0x000D: "sha512", 0x0012: "sm3_256"}


_ALG_DIGEST_SIZE = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64,
                    "sm3_256": 32}


def parse_pcr_digests(blob: bytes, bank: str, pcrs: list[int]):

    size = _ALG_DIGEST_SIZE.get(bank)
    want = sorted({int(p) for p in pcrs})
    if size is None or not want:
        return None
    if len(blob) != len(want) * size:
        return None
    return {p: blob[i * size:(i + 1) * size].hex()
            for i, p in enumerate(want)}


def pcr_read(dev: dict, bank: str, pcrs: list[int], timeout: int = BIN_TIMEOUT):

    with tempfile.NamedTemporaryFile(suffix=".pcr", delete=False) as tf:
        out = tf.name
    try:
        sel = f"{bank}:" + ",".join(str(p) for p in pcrs)
        r = _tpm(dev, "pcrread", sel, "-o", out, timeout=timeout)
        if r.returncode != 0:
            return None
        return parse_pcr_digests(Path(out).read_bytes(), bank, pcrs)
    except Exception:
        return None
    finally:
        try:
            Path(out).unlink()
        except OSError:
            pass


def pcr_reset(dev: dict, pcr: int) -> None:

    must(_tpm(dev, "pcrreset", str(pcr)), f"{dev['name']}: pcrreset {pcr}")


def pcr_extend(dev: dict, pcr: int, alg: str, digest_hex: str) -> None:
    must(_tpm(dev, "pcrextend", f"{pcr}:{alg}={digest_hex}"),
         f"{dev['name']}: pcrextend {pcr}:{alg}")


def quote(dev: dict, handle: str, selection: dict, nonce_hex: str,
          msg: Path, sig: Path, pcrblob: Path, alg: str) -> None:

    sel = " ".join(f"{bank}:" + ",".join(str(p) for p in pcrs)
                   for bank, pcrs in sorted(selection.items()))
    args = ["-c", handle, "-l", sel, "-q", nonce_hex,
            "-m", str(msg), "-s", str(sig), "-o", str(pcrblob), "-g", alg]
    must(_tpm(dev, "quote", *args, timeout=300), f"{dev['name']}: tpm2_quote")


def checkquote(ak_pub_pem: Path, msg: Path, sig: Path, pcrblob: Path,
               alg: str, nonce_hex: str):

    return sh(["tpm2_checkquote", "-u", str(ak_pub_pem), "-m", str(msg),
               "-s", str(sig), "-f", str(pcrblob), "-g", alg,
               "-q", nonce_hex], timeout=120)


def readpublic(dev: dict, handle: str, pub: Path, pem: Path) -> None:

    must(_tpm(dev, "readpublic", "-c", handle, "-o", str(pub)),
         f"{dev['name']}: tpm2_readpublic（TPM2B_PUBLIC）")
    must(_tpm(dev, "readpublic", "-c", handle, "-o", str(pem), "-f", "pem"),
         f"{dev['name']}: tpm2_readpublic（PEM）")
    if not pub.exists() or not pem.exists():
        raise SystemExit(f"{dev['name']}: readpublic did not produce a public key file")


def replay(events: list[dict], pcr: int, alg: str) -> str:

    h = hashlib.new(alg)
    val = bytes(h.digest_size)
    for e in events:
        if int(e.get("pcr", -1)) != pcr:
            continue
        if e.get("op") == "reset":
            val = bytes(h.digest_size)
            continue
        if e.get("alg") != alg:
            continue
        val = hashlib.new(alg, val + bytes.fromhex(e["digest"])).digest()
    return val.hex()


def current_events(events: list[dict], pcr: int, alg: str) -> list[dict]:

    keep: list[dict] = []
    for e in events:
        if int(e.get("pcr", -1)) != pcr:
            continue
        if e.get("op") == "reset":
            keep = []
            continue
        if e.get("alg") != alg:
            continue
        keep.append(e)
    return keep


def append_event(log: Path, rec: dict) -> None:
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")


def read_events(log: Path) -> list[dict]:
    if not log.exists():
        return []
    out: list[dict] = []
    for line in log.read_text("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def measure_and_extend(dev: dict, log: Path, pcr: int, alg: str,
                       items: list[tuple[str, str, str]]) -> int:

    n = 0
    for (build, klass, name) in items:
        f = site.image_path(build, klass, name)
        if not f.exists():
            raise SystemExit(f"Component does not exist: {f}")
        digest = hashlib.sha256(f.read_bytes()).hexdigest() if alg == "sha256" \
            else hashlib.new(alg, f.read_bytes()).hexdigest()
        pcr_extend(dev, pcr, alg, digest)
        append_event(log, {"pcr": pcr, "alg": alg, "digest": digest,
                           "build": build, "class": klass, "name": name})
        n += 1
    return n


def reset_and_log(dev: dict, log: Path, pcr: int) -> None:
    pcr_reset(dev, pcr)
    append_event(log, {"pcr": pcr, "op": "reset"})


def which(tool: str) -> str | None:
    return shutil.which(tool)

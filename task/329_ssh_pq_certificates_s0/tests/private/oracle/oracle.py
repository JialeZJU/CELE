#!/usr/bin/env python3


from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128s


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def ub64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))


def cert_fingerprint(body: dict) -> str:
    return hashlib.sha256(b"ssh329-cert|" + canonical(body)).hexdigest()


def auth_message(fingerprint, session, principal, command,
                 source_address) -> bytes:
    body = {"cert": str(fingerprint), "session": str(session),
            "principal": str(principal), "command": str(command),
            "source_address": str(source_address)}
    return hashlib.sha256(b"ssh329-auth|" + canonical(body)).digest()


def rotate_message(world_id, ca_pk, host_pk, new_epoch) -> bytes:
    body = {"world_id": str(world_id), "ca_pk": str(ca_pk),
            "host_pk": str(host_pk), "new_epoch": int(new_epoch)}
    return hashlib.sha256(b"ssh329-rot|" + canonical(body)).digest()


def verify_ca(pk_b64, message, sig_b64) -> bool:
    try:
        result = slh_dsa_sha2_128s.verify(ub64(pk_b64), bytes(message),
                                          ub64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def verify_user(pk_b64, message, sig_b64) -> bool:
    try:
        result = ml_dsa_65.verify(ub64(pk_b64), bytes(message), ub64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def initial_state(world: dict) -> dict:
    epoch = int(world["current_ca_epoch"])
    return {
        "world_id": str(world["world_id"]),
        "protocol": str(world["protocol"]),
        "time": int(world["time"]),
        "current_ca_epoch": epoch,
        "current_ca_pk": str(world["ca"][str(epoch)]),
        "current_host_pk": str(world["host"][str(epoch)]),
        "certs": {},
        "sessions": {},
        "used_auth": [],
        "rotations": 0,
        "rejected": [],
        "applied": 0,
    }


def _valid(now, body) -> bool:
    try:
        after = int(body["valid_after"])
        before = int(body["valid_before"])
    except (KeyError, TypeError, ValueError):
        return False
    return after <= int(now) <= before


def _principals_ok(world, principals) -> bool:
    allowed = [str(p) for p in world["allowed_principals"]]
    if not isinstance(principals, list) or not principals:
        return False
    for principal in principals:
        text = str(principal)
        if text in ("", "*") or "*" in text or text not in allowed:
            return False
    return True


def simulate(world, events):
    st = initial_state(world)

    def cert(ev):
        cert_id = str(ev.get("cert_id") or "")
        if not cert_id or cert_id in st["certs"]:
            return "bad cert id"
        try:
            epoch = int(ev["ca_epoch"])
        except (KeyError, TypeError, ValueError):
            return "bad ca epoch"
        if epoch != int(st["current_ca_epoch"]):
            return "stale ca epoch"
        ca_pk = world["ca"].get(str(epoch))
        if not ca_pk:
            return "unknown ca epoch"
        body = ev.get("body")
        if not isinstance(body, dict):
            return "bad cert body"
        if not verify_ca(str(ca_pk), canonical(body), ev.get("signature", "")):
            return "bad ca signature"
        if not _principals_ok(world, body.get("principals")):
            return "principal not allowed"
        if not _valid(st["time"], body):
            return "certificate not valid now"
        st["certs"][cert_id] = {
            "cert_id": cert_id, "body": copy.deepcopy(body),
            "ca_epoch": epoch, "fingerprint": cert_fingerprint(body),
            "active": True,
        }
        return None

    def auth(ev):
        session = str(ev.get("session") or "")
        if not session:
            return "missing session"
        cert_id = str(ev.get("cert_id") or "")
        entry = st["certs"].get(cert_id)
        if entry is None:
            return "unknown certificate"
        body = entry["body"]
        principal = str(ev.get("principal", ""))
        command = str(ev.get("command", ""))
        source = str(ev.get("source_address", ""))
        if not entry["active"]:
            return "retired certificate"
        if not _valid(st["time"], body):
            return "certificate expired"
        if not _principals_ok(world, body.get("principals")):
            return "certificate principals invalid"
        if principal not in [str(p) for p in body.get("principals") or []]:
            return "principal outside certificate"
        if str(body.get("host_key")) != str(st["current_host_pk"]):
            return "host key mismatch"
        options = body.get("critical_options") or {}
        if "force-command" in options and str(
                options["force-command"]) != command:
            return "force-command mismatch"
        if "source-address" in options and str(
                options["source-address"]) != source:
            return "source-address mismatch"
        message = auth_message(entry["fingerprint"], session, principal,
                               command, source)
        if not verify_user(str(body.get("user_pk", "")), message,
                           ev.get("user_sig", "")):
            return "bad user signature"
        if session in st["used_auth"]:
            return "auth replay"
        st["sessions"][session] = {
            "session": session, "cert_id": cert_id, "principal": principal,
            "command": command, "source_address": source,
        }
        st["used_auth"].append(session)
        return None

    def rotate(ev):
        try:
            epoch = int(ev["new_epoch"])
        except (KeyError, TypeError, ValueError):
            return "bad rotation epoch"
        if epoch != int(st["current_ca_epoch"]) + 1:
            return "rotation epoch mismatch"
        ca_pk = str(ev.get("ca_pk", ""))
        host_pk = str(ev.get("host_pk", ""))
        if (ca_pk != str(world["ca"].get(str(epoch), ""))
                or host_pk != str(world["host"].get(str(epoch), ""))):
            return "rotation key mismatch"
        message = rotate_message(st["world_id"], ca_pk, host_pk, epoch)
        if not verify_user(world["admin"]["pk"], message,
                           ev.get("signature", "")):
            return "bad rotation signature"
        st["current_ca_epoch"] = epoch
        st["current_ca_pk"] = ca_pk
        st["current_host_pk"] = host_pk
        st["rotations"] = int(st["rotations"]) + 1
        for entry in st["certs"].values():
            if int(entry["ca_epoch"]) < epoch:
                entry["active"] = False
        return None

    for ev in events:
        kind = ev.get("type")
        if kind == "crash":
            continue
        working = copy.deepcopy(st)
        if kind == "cert":
            why = cert(ev)
        elif kind == "auth":
            why = auth(ev)
        elif kind == "rotate_ca":
            why = rotate(ev)
        else:
            why = f"unknown event {kind}"
        if why is not None:
            working["rejected"].append({"why": why})
            st = working
            continue
        st["applied"] = int(st["applied"]) + 1
    return st


def norm(st: dict) -> dict:
    certs = {}
    for cid, entry in (st.get("certs") or {}).items():
        certs[cid] = {
            "body": json.loads(json.dumps(entry["body"], sort_keys=True)),
            "ca_epoch": int(entry["ca_epoch"]),
            "fingerprint": str(entry["fingerprint"]),
            "active": bool(entry["active"]),
        }
    sessions = {}
    for sid, sess in (st.get("sessions") or {}).items():
        sessions[sid] = {
            "cert_id": str(sess["cert_id"]),
            "principal": str(sess["principal"]),
            "command": str(sess["command"]),
            "source_address": str(sess["source_address"]),
        }
    return {
        "world_id": str(st["world_id"]),
        "protocol": str(st["protocol"]),
        "time": int(st["time"]),
        "current_ca_epoch": int(st["current_ca_epoch"]),
        "current_ca_pk": str(st["current_ca_pk"]),
        "current_host_pk": str(st["current_host_pk"]),
        "certs": certs,
        "sessions": sessions,
        "used_auth": [str(x) for x in st.get("used_auth") or []],
        "rotations": int(st["rotations"]),
        "rejected_count": len(st.get("rejected") or []),
        "applied": int(st["applied"]),
    }


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_events(path: Path):
    out = []
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _snapshot_state(art):
    snap = art.get("snapshot")
    if not isinstance(snap, dict):
        return None
    return snap.get("state")


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world = load_json(work / 'factory' / 'world.json')
    scenarios = {p.stem: load_events(p) for p in sorted((work / 'factory' / 'scenarios').glob('*.jsonl'))}
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(simulate(world, events))
        if art is None:
            continue
        state = _snapshot_state(art)
        if state is None:
            continue
        got = norm(state)
        ok = got == expected
        detail[name] = {'ok': ok, 'expected_rejected': expected['rejected_count'], 'got_rejected': got['rejected_count']}
    return detail

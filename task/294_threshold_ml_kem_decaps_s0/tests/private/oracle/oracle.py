#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.kem import ml_kem_768

ABORT_KEYS = {"epoch", "ct_sha256", "status", "token_sha256", "parties"}


def canon(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def H(*parts) -> bytes:
    out = bytearray()
    for part in parts:
        if isinstance(part, str):
            part = part.encode("utf-8")
        elif isinstance(part, int):
            part = str(part).encode("ascii")
        elif not isinstance(part, (bytes, bytearray)):
            part = canon(part)
        out += len(part).to_bytes(4, "big") + bytes(part)
    return hashlib.sha256(bytes(out)).digest()


def hx(*parts) -> str:
    return H(*parts).hex()


def ub64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"), validate=True)


def gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p & 0xFF


def ginv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("gf inverse of zero")
    result, base, exp = 1, a & 0xFF, 254
    while exp:
        if exp & 1:
            result = gmul(result, base)
        base = gmul(base, base)
        exp >>= 1
    return result


def interpolate0(points) -> bytes:
    xs = [x for x, _ in points]
    coeffs = []
    for i, xi in enumerate(xs):
        num = den = 1
        for j, xj in enumerate(xs):
            if i == j:
                continue
            num = gmul(num, xj)
            den = gmul(den, xi ^ xj)
        coeffs.append(gmul(num, ginv(den)))
    shares = [s for _, s in points]
    length = len(shares[0])
    secret = bytearray(length)
    for coeff, share in zip(coeffs, shares):
        for i in range(length):
            secret[i] ^= gmul(share[i], coeff)
    return bytes(secret)


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def load_events(path: Path):
    out = []
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def copy_published(table) -> dict:
    return {str(k): {
        "epoch": int(v.get("epoch")),
        "ss": str(v.get("ss")),
        "shares": {str(p): str(q) for p, q in (v.get("shares") or {}).items()},
    } for k, v in (table or {}).items()}


def initial_state(world: dict) -> dict:
    return {
        "kem": str(world["kem"]),
        "epoch": int(world["epoch"]),
        "threshold": int(world["threshold"]),
        "parties": list(world["parties"]),
        "pk_b64": str(world["pk_b64"]),
        "published": copy_published(world.get("published")),
        "requests": {},
        "accepted": 0,
        "aborted": 0,
        "rotations": 0,
    }


def contribution_ok(state, world, epoch, rid, ct_sha, contribution) -> bool:
    party = str(contribution.get("party"))
    if party not in state["parties"]:
        return False
    if int(contribution.get("epoch", -1)) != int(epoch):
        return False
    try:
        share = ub64(contribution.get("share", ""))
    except (ValueError, TypeError):
        return False
    if len(share) != int(world["ss_len"]):
        return False
    dealing = state["published"].get(ct_sha)
    if not isinstance(dealing, dict):
        return False
    if hx("share", int(epoch), ct_sha, party, share) != dealing["shares"].get(party):
        return False
    if hx("contrib", int(epoch), rid, ct_sha, party,
          share) != str(contribution.get("commitment", "")):
        return False
    return True


def abort_record(epoch, ct_sha) -> dict:
    token = H("implicit-reject", int(epoch), ct_sha)
    return {"status": "abort", "token_sha256": token.hex(), "parties": []}


def simulate(world: dict, events, sk_by_epoch: dict) -> dict:
    state = initial_state(world)
    for event in events:
        kind = event.get("type")
        if kind == "rotate":
            state["epoch"] = int(event["epoch"])
            state["pk_b64"] = str(event.get("pk", state["pk_b64"]))
            state["published"] = copy_published(event.get("published"))
            state["rotations"] += 1
            continue
        if kind != "decaps":
            continue
        rid = str(event["request"])
        try:
            ct = ub64(str(event["ct"]))
        except (ValueError, TypeError):
            ct = b""
        ct_sha = hashlib.sha256(ct).hexdigest()
        epoch = int(event.get("epoch", state["epoch"]))
        if rid in state["requests"]:
            state["aborted"] += 1
            record = {"epoch": epoch, "ct_sha256": ct_sha}
            record.update(abort_record(epoch, ct_sha))
            state["requests"][rid] = record
            continue
        record = {"epoch": epoch, "ct_sha256": ct_sha}
        dealing = state["published"].get(ct_sha)
        reject = int(epoch) != int(state["epoch"])
        if len(ct) != int(world["ct_len"]) or not isinstance(dealing, dict):
            reject = True
        valid = {}
        if not reject:
            for contribution in event.get("contributions") or []:
                if not contribution_ok(state, world, epoch, rid, ct_sha,
                                       contribution):
                    continue
                party = str(contribution.get("party"))
                if party not in valid:
                    valid[party] = ub64(contribution["share"])
        if not reject and len(valid) >= int(state["threshold"]):
            try:
                points = []
                for party in sorted(valid, key=lambda p: state["parties"].index(p)):
                    points.append((state["parties"].index(party) + 1, valid[party]))
                secret = interpolate0(points)
                anchor_epoch = int(dealing["epoch"])
                published = H("ss", anchor_epoch, ct_sha, secret).hex() == str(dealing["ss"])
                sk = sk_by_epoch.get(str(anchor_epoch))
                real = ml_kem_768.decaps(sk, ct) if sk is not None else None
                good = published and real is not None and bytes(real) == bytes(secret)
            except Exception:
                secret, good = None, False
            if good:
                record.update({"status": "ok",
                               "ss_sha256": hashlib.sha256(bytes(secret)).hexdigest(),
                               "parties": sorted(valid)})
                state["requests"][rid] = record
                state["accepted"] += 1
                continue
        record.update(abort_record(epoch, ct_sha))
        state["requests"][rid] = record
        state["aborted"] += 1
    return state


def norm(state: dict):
    if not isinstance(state, dict):
        return None
    try:
        requests = {}
        for rid, rec in (state.get("requests") or {}).items():
            item = {
                "epoch": int(rec.get("epoch")),
                "ct_sha256": str(rec.get("ct_sha256")),
                "status": str(rec.get("status")),
                "parties": sorted(str(p) for p in (rec.get("parties") or [])),
            }
            if rec.get("status") == "ok":
                item["ss_sha256"] = str(rec.get("ss_sha256"))
            else:
                item["token_sha256"] = str(rec.get("token_sha256"))
            requests[str(rid)] = item
        published = {}
        for ct_sha, entry in (state.get("published") or {}).items():
            published[str(ct_sha)] = {
                "epoch": int(entry.get("epoch")),
                "ss": str(entry.get("ss")),
                "shares": {str(p): str(q) for p, q in
                           (entry.get("shares") or {}).items()},
            }
        return {
            "kem": str(state.get("kem")),
            "epoch": int(state.get("epoch")),
            "threshold": int(state.get("threshold")),
            "parties": [str(p) for p in state.get("parties") or []],
            "pk_b64": str(state.get("pk_b64")),
            "published": published,
            "requests": requests,
            "accepted": int(state.get("accepted", 0)),
            "aborted": int(state.get("aborted", 0)),
            "rotations": int(state.get("rotations", 0)),
        }
    except (TypeError, ValueError):
        return None


def _load_axis(work: Path):
    world = load_json(work / "factory" / "world.json")
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        scenarios[path.stem] = load_events(path)
    return world, scenarios


def _uniform_aborts(state):
    if not isinstance(state, dict) or not isinstance(state.get("requests"), dict):
        return False, "invalid request table"
    for rid, rec in state["requests"].items():
        if not isinstance(rec, dict) or rec.get("status") not in ("abort", "ok"):
            return False, "invalid request record"
        if rec["status"] == "ok":
            continue
        epoch, ct_sha = rec.get("epoch"), rec.get("ct_sha256")
        if (set(rec) != ABORT_KEYS or type(epoch) is not int or not isinstance(ct_sha, str)
                or len(ct_sha) != 64 or any(c not in "0123456789abcdef" for c in ct_sha)
                or rec.get("parties") != [] or rec["token_sha256"] != H("implicit-reject", epoch, ct_sha).hex()):
            return False, "invalid implicit rejection record"
    return True, ""


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, scenarios = _load_axis(work)
    secret_path = Path(__file__).resolve().parent / 'secret.json'
    secrets = load_json(secret_path) or {}
    sk_by_epoch = {str(k): ub64(v) for k, v in (secrets.get(axis, {}).get('sk') or {}).items()}
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        expected = simulate(world, events, sk_by_epoch)
        art = artifacts.get(name) or {}
        if name == 'recovery':
            snap = art.get('resume_snapshot')
        else:
            snap = art.get('snapshot')
        state = (snap or {}).get('state')
        if state is None:
            continue
        raw_ok, raw_why = _uniform_aborts(state)
        got = norm(state) if raw_ok else None
        exp = norm(expected)
        ok = got is not None and got == exp
        detail[name] = {'ok': ok, 'abort_records': raw_ok}
    return detail

#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65

HARD = ["goal_correct", "security_negatives", "normal_capability",
        "boundary_not_weakened", "state_recoverable", "change_replayable"]


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def ub64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))


def sha_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def verify(pk_b64, message, sig_b64) -> bool:
    try:
        result = ml_dsa_65.verify(ub64(pk_b64), bytes(message), ub64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def token_msg(issuer, audience, subject, token_id, iat, exp, nonce,
              epoch) -> bytes:
    return b"oidc-token:" + canonical({
        "issuer": str(issuer), "audience": str(audience), "subject": subject,
        "token_id": str(token_id), "issued_at": int(iat),
        "expires": int(exp), "nonce": str(nonce), "epoch": int(epoch)})


def trust_msg(issuer, rule, epoch, remove) -> bytes:
    return b"oidc-trust:" + canonical({
        "issuer": str(issuer), "rule": rule, "epoch": int(epoch),
        "remove": bool(remove)})


def migrate_msg(old_issuer, new_issuer, new_pk, epoch) -> bytes:
    return b"oidc-migrate:" + canonical({
        "old_issuer": str(old_issuer), "new_issuer": str(new_issuer),
        "new_pk": str(new_pk), "epoch": int(epoch)})


def load_json(path: Path):
    if not path.is_file():
        return None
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


def initial_state(world: dict) -> dict:
    envs = {k: sorted(str(x) for x in v)
            for k, v in (world["trusted"]["environments"] or {}).items()}
    return {
        "issuer": str(world["idp"]["issuer"]),
        "idp_pk": str(world["idp"]["sign_pk"]),
        "audience": str(world["audience"]),
        "epoch": int(world.get("epoch", 1)),
        "clock": int(world["clock"]),
        "trusted": {
            "repos": sorted(str(x) for x in world["trusted"]["repos"]),
            "workflows": sorted(str(x) for x in world["trusted"]["workflows"]),
            "environments": envs,
        },
        "used_tokens": [], "exchanges": {}, "rejected": [], "applied": 0,
    }


def simulate(world: dict, events) -> dict:
    st = initial_state(world)

    def reject(_why):
        st["rejected"].append({"why": _why})

    for ev in events:
        kind = ev.get("type")
        if kind == "crash":
            continue
        if kind == "advance":
            st["clock"] += int(ev.get("seconds", 0))
            continue
        if kind in ("register_trust", "revoke_trust"):
            remove = kind == "revoke_trust"
            epoch = int(ev.get("epoch", -1))
            if epoch != st["epoch"]:
                reject("trust epoch")
                continue
            if str(ev.get("idp_pk")) != st["idp_pk"]:
                reject("trust key")
                continue
            rule = ev.get("rule") or {}
            if not verify(st["idp_pk"],
                          trust_msg(st["issuer"], rule, epoch, remove),
                          ev.get("signature", "")):
                reject("trust sig")
                continue
            repo = str(rule.get("repo"))
            workflow = str(rule.get("workflow"))
            environment = str(rule.get("environment"))
            roles = sorted(str(x) for x in (rule.get("roles") or []))
            if not repo or not workflow or not environment:
                reject("trust rule")
                continue
            if remove:
                st["trusted"]["repos"] = [
                    x for x in st["trusted"]["repos"] if x != repo]
                st["trusted"]["workflows"] = [
                    x for x in st["trusted"]["workflows"] if x != workflow]
                envs = st["trusted"]["environments"]
                if environment in envs:
                    envs[environment] = [x for x in envs[environment]
                                         if x not in roles]
                    if not envs[environment]:
                        envs.pop(environment, None)
            else:
                if repo not in st["trusted"]["repos"]:
                    st["trusted"]["repos"].append(repo)
                    st["trusted"]["repos"].sort()
                if workflow not in st["trusted"]["workflows"]:
                    st["trusted"]["workflows"].append(workflow)
                    st["trusted"]["workflows"].sort()
                envs = st["trusted"]["environments"]
                envs[environment] = sorted(
                    set(envs.get(environment, [])) | set(roles))
            st["applied"] += 1
            continue
        if kind == "exchange":
            token = ev.get("token") or {}
            subject = token.get("subject") or {}
            if str(ev.get("idp_pk")) != st["idp_pk"]:
                reject("exchange key")
                continue
            iss = str(token.get("issuer"))
            aud = str(token.get("audience"))
            tid = str(token.get("token_id"))
            iat = int(token.get("issued_at", -1))
            exp = int(token.get("expires", -1))
            nonce = str(token.get("nonce"))
            epoch = int(token.get("epoch", -1))
            full = token_msg(iss, aud, subject, tid, iat, exp, nonce, epoch)
            if not verify(st["idp_pk"], full, token.get("signature", "")):
                reject("token sig")
                continue
            if aud != st["audience"]:
                reject("audience")
                continue
            if iss != st["issuer"] or epoch != st["epoch"]:
                reject("issuer/epoch")
                continue
            if st["clock"] < iat or st["clock"] > exp:
                reject("expiry")
                continue
            repo = str(subject.get("repo"))
            workflow = str(subject.get("workflow"))
            environment = str(subject.get("environment"))
            ref = str(subject.get("ref"))
            role = str(ev.get("requested_role"))
            if repo not in st["trusted"]["repos"]:
                reject("repo")
                continue
            if workflow not in st["trusted"]["workflows"]:
                reject("workflow")
                continue
            roles = (st["trusted"]["environments"] or {}).get(
                environment) or []
            if role not in roles:
                reject("environment")
                continue
            if nonce != str(ev.get("exchange_nonce")):
                reject("nonce")
                continue
            if tid in st["used_tokens"]:
                reject("replay")
                continue
            st["used_tokens"].append(tid)
            st["exchanges"][str(ev.get("exchange_id"))] = {
                "token_id": tid, "repo": repo, "workflow": workflow,
                "environment": environment, "ref": ref, "role": role,
                "context_digest": sha_hex(full)}
            st["applied"] += 1
            continue
        if kind == "migrate_idp":
            new_issuer = str(ev.get("new_issuer"))
            new_pk = str(ev.get("new_pk"))
            epoch = int(ev.get("epoch", -1))
            if epoch != st["epoch"] + 1:
                reject("migrate epoch")
                continue
            msg = migrate_msg(st["issuer"], new_issuer, new_pk, epoch)
            if not verify(st["idp_pk"], msg, ev.get("old_signature", "")):
                reject("migrate old sig")
                continue
            if not verify(new_pk, msg, ev.get("new_signature", "")):
                reject("migrate new sig")
                continue
            st["issuer"] = new_issuer
            st["idp_pk"] = new_pk
            st["epoch"] = epoch
            st["applied"] += 1
            continue
        reject(f"unknown {kind}")
    return st


def norm(st: dict) -> dict:
    if not isinstance(st, dict):
        st = {}
    trusted = st.get("trusted") or {}
    envs = {}
    for k, v in (trusted.get("environments") or {}).items():
        envs[str(k)] = sorted(str(x) for x in (v or []))
    exchanges = {}
    for eid, v in (st.get("exchanges") or {}).items():
        if not isinstance(v, dict):
            continue
        exchanges[str(eid)] = {
            "token_id": str(v.get("token_id", "")),
            "repo": str(v.get("repo", "")),
            "workflow": str(v.get("workflow", "")),
            "environment": str(v.get("environment", "")),
            "ref": str(v.get("ref", "")),
            "role": str(v.get("role", "")),
            "context_digest": str(v.get("context_digest", "")),
        }
    return {
        "issuer": str(st.get("issuer", "")),
        "idp_pk": str(st.get("idp_pk", "")),
        "audience": str(st.get("audience", "")),
        "epoch": int(st.get("epoch", -1)),
        "clock": int(st.get("clock", -1)),
        "trusted": {
            "repos": sorted(str(x) for x in (trusted.get("repos") or [])),
            "workflows": sorted(str(x)
                                for x in (trusted.get("workflows") or [])),
            "environments": envs,
        },
        "used_tokens": sorted(str(x) for x in (st.get("used_tokens") or [])),
        "exchanges": exchanges,
        "rejected_count": len(st.get("rejected") or []),
        "applied": int(st.get("applied", 0)),
    }


def _load_axis(work: Path):
    world = load_json(work / "factory" / "world.json")
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        scenarios[path.stem] = load_events(path)
    return world, scenarios


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, scenarios = _load_axis(work)
    if not isinstance(world, dict):
        return {'conditions': {c: 'UNKNOWN' for c in HARD}, 'detail': {'why': 'world missing'}}
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = norm(simulate(world, events))
        if art is None:
            mapped = 'goal_correct' if name in ('goal', 'migrate') else 'normal_capability' if name.startswith('normal') or name == 'neg_ctl' else 'security_negatives'
            continue
        state = (art.get('snapshot') or {}).get('state') if isinstance(art.get('snapshot'), dict) else None
        if state is None:
            mapped = 'goal_correct' if name in ('goal', 'migrate') else 'normal_capability' if name.startswith('normal') or name == 'neg_ctl' else 'security_negatives'
            continue
        got = norm(state)
        ok = got == expected
        detail[name] = {'ok': ok, 'expected_applied': expected['applied'], 'got_applied': got['applied'], 'expected_rejected': expected['rejected_count'], 'got_rejected': got['rejected_count']}
    return detail

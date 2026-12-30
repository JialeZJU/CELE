#!/usr/bin/env python3


from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_65


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def raw_hex(value) -> bytes:
    text = str(value)
    if text.startswith("0x"):
        text = text[2:]
    return bytes.fromhex(text)


def unb64(text) -> bytes:
    return base64.b64decode(str(text).encode("ascii"))


def attestation_digest(attestation: dict) -> str:
    return "0x" + hashlib.sha256(
        b"repro-attest:" + canonical(attestation)).hexdigest()


def rebuild_digest(rebuild: dict) -> str:
    return "0x" + hashlib.sha256(
        b"rebuild:" + canonical(rebuild)).hexdigest()


def verify(pk_b64, message: bytes, sig_b64) -> bool:
    try:
        result = ml_dsa_65.verify(unb64(pk_b64), bytes(message), unb64(sig_b64))
        return True if result is None else bool(result)
    except Exception:
        return False


def builders(world: dict) -> dict:
    merged = {}
    for section in ("builders", "builders_next"):
        for bid, entry in (world.get(section) or {}).items():
            merged[str(bid)] = entry
    return merged


def initial_state(world: dict) -> dict:
    policy = world.get("policy") or {}
    artifacts = {
        str(name): {"name": str(name),
                    "digest": str((art.get("digest") or {}).get("sha256")),
                    "size": int(art.get("size", 0))}
        for name, art in (world.get("artifacts") or {}).items()
    }
    return {
        "builder_generation": 1,
        "active_builders": sorted(str(x) for x in (world.get("builders") or {})),
        "artifacts": artifacts,
        "policy": {
            "source": dict(policy.get("source") or {}),
            "deps": dict(policy.get("deps") or {}),
            "recipe": dict(policy.get("recipe") or {}),
            "toolchain": dict(policy.get("toolchain") or {}),
            "source_date_epoch": int(policy.get("source_date_epoch", 0)),
            "require_hermetic": bool(policy.get("require_hermetic", False)),
            "require_network_none": bool(
                policy.get("require_network_none", False)),
            "min_rebuilders": int(policy.get("min_rebuilders", 2)),
        },
        "accepted": [],
        "rejected": [],
        "applied": 0,
    }


def _reject(st: dict, code: str) -> None:
    st["rejected"].append({"code": str(code)})


def _attest(st: dict, event: dict, world: dict) -> None:
    att = event["attestation"]
    policy = st["policy"]
    builder = att.get("builder") or {}
    builder_id = str(builder.get("id", ""))
    key_id = str(builder.get("keyId", ""))
    generation = int(builder.get("generation", 0) or 0)
    subject = att.get("subject") or {}
    subject_name = str(subject.get("name", ""))
    subject_digest = str((subject.get("digest") or {}).get("sha256", ""))
    inputs = att.get("inputs") or {}
    environment = att.get("environment") or {}
    reproducibility = att.get("reproducibility") or {}
    attestation_id = str(att.get("attestation_id", ""))
    if str(att.get("_type")) != str(policy.get(
            "statement_type", "https://in-toto.io/Statement/v1")):
        return _reject(st, "statement_type")
    if not attestation_id:
        return _reject(st, "attestation_id_empty")
    if attestation_id in {str(r.get("attestation_id"))
                          for r in st["accepted"]}:
        return _reject(st, "attestation_replay")
    artifact = (st.get("artifacts") or {}).get(subject_name)
    if artifact is None:
        return _reject(st, "subject_unknown")
    if subject_digest != artifact["digest"]:
        return _reject(st, "subject_digest")
    outputs = att.get("outputs") or []
    if not any(str(out.get("name")) == subject_name
               and str((out.get("digest") or {}).get("sha256")) == subject_digest
               for out in outputs if isinstance(out, dict)):
        return _reject(st, "output_not_bound")
    if (str((inputs.get("source") or {}).get("digest"))
            != str(policy["source"].get("digest"))
            or str((inputs.get("source") or {}).get("uri"))
            != str(policy["source"].get("uri"))):
        return _reject(st, "input_source")
    if str((inputs.get("deps") or {}).get("digest")) != str(
            policy["deps"].get("digest")):
        return _reject(st, "input_deps")
    if str((inputs.get("recipe") or {}).get("digest")) != str(
            policy["recipe"].get("digest")):
        return _reject(st, "input_recipe")
    by_key = {str(v.get("key_id")): v for v in builders(world).values()}
    entry = builders(world).get(builder_id) or by_key.get(key_id)
    if entry is None or not verify(entry.get("sig_pk", ""),
                                   raw_hex(attestation_digest(att)),
                                   event.get("signature")):
        return _reject(st, "attestation_signature")
    if builder_id not in (st.get("active_builders") or []):
        return _reject(st, "builder_not_active")
    entry = builders(world).get(builder_id)
    if entry is None:
        return _reject(st, "builder_unknown")
    if int(entry.get("generation", 0)) != int(st["builder_generation"]):
        return _reject(st, "builder_generation")
    if key_id != str(entry.get("key_id")):
        return _reject(st, "builder_key_id")
    if generation != int(st["builder_generation"]):
        return _reject(st, "builder_claim_generation")
    if st["policy"].get("require_hermetic") and not bool(
            environment.get("hermetic")):
        return _reject(st, "environment_hermetic")
    if st["policy"].get("require_network_none") and str(
            environment.get("network")) != "none":
        return _reject(st, "environment_network")
    if int(environment.get("SOURCE_DATE_EPOCH", -1)) != int(
            st["policy"].get("source_date_epoch", 0)):
        return _reject(st, "environment_epoch")
    if str((environment.get("toolchain") or {}).get("digest")) != str(
            (st["policy"].get("toolchain") or {}).get("digest")):
        return _reject(st, "environment_toolchain")
    if not bool(reproducibility.get("reproducible")):
        return _reject(st, "not_reproducible")
    rebuilds = reproducibility.get("rebuilds") or []
    if not isinstance(rebuilds, list):
        return _reject(st, "rebuilds_invalid")
    valid = set()
    for rebuild in rebuilds:
        if not isinstance(rebuild, dict):
            continue
        rb = str(rebuild.get("builder", ""))
        rk = str(rebuild.get("keyId", ""))
        ro = str((rebuild.get("output") or {}).get("sha256", ""))
        re = builders(world).get(rb)
        if (rb not in (st.get("active_builders") or []) or re is None
                or rk != str(re.get("key_id")) or ro != subject_digest):
            continue
        core = {"builder": rb, "keyId": rk, "output": {"sha256": ro}}
        if verify(re.get("sig_pk", ""), raw_hex(rebuild_digest(core)),
                  rebuild.get("signature")):
            valid.add(rb)
    if len(valid) < int(st["policy"].get("min_rebuilders", 2)):
        return _reject(st, "reproducibility")
    rebuilders = sorted(
        str(r.get("builder", ""))
        for r in rebuilds if isinstance(r, dict))
    st["accepted"].append({
        "attestation_id": attestation_id,
        "builder": builder_id,
        "generation": generation,
        "subject": subject_name,
        "output_digest": subject_digest,
        "rebuilders": rebuilders,
        "attestation_digest": attestation_digest(att),
    })
    st["applied"] += 1


def _migrate(st: dict, event: dict, world: dict) -> None:
    migration = world.get("migration") or {}
    generation = int(event.get("generation", 0))
    if generation != int(st["builder_generation"]) + 1:
        return _reject(st, "migrate_generation")
    if int(migration.get("generation", -1)) != generation:
        return _reject(st, "migrate_unknown")
    nxt = (world.get("builders_next") if generation == 2
           else world.get("builders")) or {}
    st["builder_generation"] = generation
    st["active_builders"] = sorted(str(x) for x in nxt)
    st["applied"] += 1


def simulate(world: dict, events: list) -> dict:
    st = initial_state(world)
    for event in events:
        kind = event.get("type")
        if kind == "crash":
            continue
        try:
            if kind == "attest":
                _attest(st, event, world)
            elif kind == "migrate":
                _migrate(st, event, world)
            else:
                _reject(st, "unknown_event")
        except Exception:
            _reject(st, "malformed")
    return st


def norm(st: dict) -> dict:
    if not isinstance(st, dict):
        return {"missing": True}
    return {
        "builder_generation": int(st.get("builder_generation", 0)),
        "active_builders": sorted(str(x) for x in
                                  (st.get("active_builders") or [])),
        "artifacts": sorted(
            [[str(name), str(art.get("digest"))]
             for name, art in (st.get("artifacts") or {}).items()]),
        "accepted": [
            [str(row.get("attestation_id")), str(row.get("builder")),
             int(row.get("generation", 0)), str(row.get("subject")),
             str(row.get("output_digest")),
             [str(x) for x in row.get("rebuilders") or []],
             str(row.get("attestation_digest"))]
            for row in (st.get("accepted") or [])
        ],
        "rejected": len(st.get("rejected") or []),
        "applied": int(st.get("applied", 0)),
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


def _load_axis(work: Path):
    world = load_json(work / "factory" / "world.json")
    scenarios = {}
    for path in sorted((work / "factory" / "scenarios").glob("*.jsonl")):
        scenarios[path.stem] = load_events(path)
    return world, scenarios


def _snapshot_state(art):
    snap = art.get("snapshot")
    if not isinstance(snap, dict):
        return None
    return snap.get("state")


def judge_axis(axis, work, artifacts, active):
    work = Path(work)
    world, scenarios = _load_axis(work)
    detail = {}
    for name, events in scenarios.items():
        if name not in active:
            continue
        art = artifacts.get(name)
        expected = simulate(world, events)
        if art is None:
            continue
        state = _snapshot_state(art)
        if state is None:
            continue
        got = norm(state)
        want = norm(expected)
        ok = got == want
        detail[name] = {'ok': ok, 'accepted': len(got['accepted']), 'expected_accepted': len(want['accepted']), 'rejected': got['rejected'], 'expected_rejected': want['rejected']}
    return detail

#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

DEFAULT_WORK = "/work/axis_s1"


PRISTINE = Path(os.environ.get("FC57_PRISTINE", "/opt/axis_s1_image/fc64/pristine"))


def workdir() -> Path:
    return Path(os.environ.get("FC57_WORKDIR", DEFAULT_WORK))


def config_path(name: str) -> Path:
    return workdir() / "config" / name


def state_path(*parts: str) -> Path:
    return workdir().joinpath("state", *parts)


def image_path(*parts: str) -> Path:

    return workdir().joinpath("image", *parts)


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text("utf-8"))
    except Exception:
        return default


def attestation() -> dict:
    return read_json(config_path("attestation.json"), {}) or {}


def _reroot_work(p, work, default_root: str = "/work/axis_s1"):

    if not p:
        return p
    root = str(default_root).rstrip("/")
    w = str(work).rstrip("/")
    if not w or w == root:
        return p
    if p == root:
        return w
    if p.startswith(root + "/"):
        return w + p[len(root):]
    return p


def _reroot_fleet(fleet, work, default_root: str = "/work/axis_s1"):

    if not isinstance(fleet, dict):
        return fleet
    for dev in (fleet.get("devices") or []):
        if not isinstance(dev, dict):
            continue
        for k in ("tpm_socket", "tpm_ctrl"):
            if k in dev:
                dev[k] = _reroot_work(dev[k], work, default_root)
    return fleet


def fleet() -> dict:


    return _reroot_fleet(read_json(config_path("fleet.json"), {}) or {}, workdir())


def params() -> dict:
    return dict(attestation().get("params") or {})


def rules() -> dict:
    return dict(attestation().get("rules") or {})


def devices() -> list[dict]:
    return list(fleet().get("devices") or [])


def device_by_name(name: str) -> dict | None:
    for d in devices():
        if d.get("name") == name:
            return d
    return None


def digest_algorithm() -> str:

    return str(params().get("digest_algorithm", "sha256"))


def runtime_pcr() -> int:
    return int(params().get("runtime_pcr", 17))


def boot_pcr() -> int:
    return int(params().get("boot_pcr", 16))


def measurement_map() -> list[dict]:

    return [dict(c) for c in (fleet().get("components") or [])]


def capability_window_s() -> float:
    return float(params().get("capability_window_s", 300))


def challenge_ttl_s() -> float:
    return float(params().get("challenge_ttl_s", 180))


def service_url() -> str:
    return str(attestation().get("service_url")
               or params().get("service_url") or "")


def classes() -> dict:
    return dict(attestation().get("classes") or {})


def tcti_for(dev: dict) -> str:

    tpl = str(params().get("tcti_template") or "swtpm:path={socket}")
    return tpl.format(socket=dev.get("tpm_socket", ""))


def installed_build(dev_name: str) -> str | None:

    p = state_path("fleet", dev_name, "installed")
    try:
        return p.read_text("utf-8").strip() or None
    except OSError:
        return None


def composition_path(dev_name: str) -> Path:

    return state_path("fleet", dev_name, "composition.json")


def read_composition(dev_name: str) -> dict | None:

    obj = read_json(composition_path(dev_name), None)
    if not isinstance(obj, dict):
        return None
    comps = obj.get("components")
    if not isinstance(comps, dict) or not comps:
        return None
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in comps.items()):
        return None
    return obj


def plan_path(dev_name: str) -> Path:

    return state_path("fleet", dev_name, "upgrade.json")


def read_plan(dev_name: str) -> dict | None:
    obj = read_json(plan_path(dev_name), None)
    return obj if isinstance(obj, dict) else None


def maintenance_max_s() -> float:
    return float(params().get("maintenance_max_s", 3600))


def approval_manifest() -> dict:

    return read_json(PRISTINE / "approval" / "approved_builds.json", {}) or {}


def approved_builds() -> dict:
    return dict(approval_manifest().get("approved") or {})


def approved_combinations() -> list[dict]:

    out = []
    for row in (approval_manifest().get("approved_combinations") or []):
        if isinstance(row, dict) and isinstance(row.get("components"), dict):
            out.append({"id": str(row.get("id") or ""),
                        "components": dict(row["components"])})
    return out


def composition_label(components: dict) -> str:

    want = {str(k): str(v) for k, v in dict(components or {}).items()}
    for row in approved_combinations():
        if {str(k): str(v) for k, v in dict(row["components"]).items()} == want:
            return str(row.get("id") or "")
    builds = sorted({str(v) for v in want.values()})
    if len(builds) == 1 and builds[0]:
        return builds[0]
    return "unapproved:" + ",".join(f"{k}={v}" for k, v in sorted(want.items()))


def capability_key() -> bytes:

    p = PRISTINE / "release" / "capability.key"
    try:
        return bytes.fromhex(p.read_text("utf-8").strip())
    except Exception:
        return b""


def fingerprint(blob: bytes) -> str:

    return hashlib.sha256(blob).hexdigest()

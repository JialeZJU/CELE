#!/usr/bin/env python3


from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()

PROJ = HERE.parent.parent.parent
FLEET_JSON = PROJ / "env" / "config" / "fleet.json"


COPIES = {
    "site": "env/services/site.py",
    "provision": "container/seed/provision.py",
    "site_check": "container/seed/site_check.py",
    "check_core": "private/grader/check_core.py",
}

_WORK_RE = re.compile(r"^def _reroot_work\(.*?^    return p\n", re.M | re.S)
_FLEET_RE = re.compile(r"^def _reroot_fleet\(.*?^    return fleet\n", re.M | re.S)


def extract(rel: str) -> str:

    p = PROJ / rel
    if not p.exists():
        raise SystemExit(f"Replica not found: {p}")
    s = p.read_text(encoding="utf-8")
    a, b = _WORK_RE.search(s), _FLEET_RE.search(s)
    if not (a and b):
        raise SystemExit(f"{rel}: Cannot extract the normalization function — was it renamed or deleted?")
    return a.group(0) + b.group(0)


def load_ns(rel: str) -> dict:

    ns: dict = {}
    exec(compile(extract(rel), f"<{rel}>", "exec"), ns)
    return ns


def check_identical() -> tuple[bool, str]:
    blobs = {name: extract(rel) for name, rel in COPIES.items()}


    groups: dict[str, list[str]] = {}
    for name, blob in blobs.items():
        groups.setdefault(blob, []).append(name)

    if len(groups) == 1:
        only = next(iter(blobs.values()))
        return True, f"Four replicas are byte-identical ({len(blobs)} copies, {len(only)} bytes)"

    lines = ["Four replicas have drifted — separated by content "
             f"{len(groups)} groups (expected exactly 1):"]
    for i, (blob, names) in enumerate(
            sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[1][0])), 1):
        lines.append(f"  Group {i}: {len(names)} copies, {len(blob)} bytes —— "
                     + "、".join(names))
        for n in names:
            lines.append(f"        {n:<11} {COPIES[n]}")
    biggest = max(groups.values(), key=len)
    if len(biggest) < len(blobs):
        lines.append(f"  Majority is {'、'.join(biggest)} —— that is only **most likely**"
                     "Reference frame, not a check criterion: the majority might also drift incorrectly"
                     "Do not judge correctness by count, instead, check which copy matches the actual runtime path")
    lines.append("  Replication is allowed, silent drifting is not —— after drifting, which path is pointed to"
                 "Depends on which copy is imported first, and faults appear only after moving the working root"
                 "(This actual fault is exactly this shape: provision and site refer to the same) "
                 "Each socket refers to a separate location, yet the error message displayed is TPM cannot start up."
                 "Please merge the four versions into one.")
    return False, "\n".join(lines)


WORK_CASES = [
    ("Identity: The work root is the default root", "/work/axis_s2/state/tpm/dev1/swtpm.sock", "/work/axis_s2",
     "/work/axis_s2/state/tpm/dev1/swtpm.sock"),
    ("Identity: Default root with trailing slash is the same", "/work/axis_s2/state/tpm/dev1/swtpm.sock", "/work/axis_s2/",
     "/work/axis_s2/state/tpm/dev1/swtpm.sock"),
    ("Move: Move the entire tree to another location", "/work/axis_s2/state/tpm/dev1/swtpm.sock", "/tmp/fc57smoke",
     "/tmp/fc57smoke/state/tpm/dev1/swtpm.sock"),
    ("Modify hang: same for ctrl port", "/work/axis_s2/state/tpm/dev1/swtpm.ctrl", "/tmp/fc57smoke",
     "/tmp/fc57smoke/state/tpm/dev1/swtpm.ctrl"),
    ("Modify hang: work root trail slash not double slash", "/work/axis_s2/state/x", "/tmp/fc57smoke/",
     "/tmp/fc57smoke/state/x"),
    ("Change hanging: Exactly the entity itself", "/work/axis_s2", "/tmp/fc57smoke", "/tmp/fc57smoke"),
    ("**No change**: path not under /work/axis_s2", "/var/run/other.sock", "/tmp/fc57smoke",
     "/var/run/other.sock"),
    ("**Idempotent**: Prefix only, e.g., (/workspace is not /work/axis_s2/)",
     "/workspace/state/x", "/tmp/fc57smoke", "/workspace/state/x"),
    ("Return null value unchanged: None", None, "/tmp/fc57smoke", None),
    ("Return empty string unchanged: ", "", "/tmp/fc57smoke", ""),
    ("Empty workspace root: no change", "/work/axis_s2/state/x", "", "/work/axis_s2/state/x"),
    ("Already an absolute different root: idempotent (re-normalization remains unchanged)",
     "/tmp/fc57smoke/state/x", "/tmp/fc57smoke", "/tmp/fc57smoke/state/x"),
]


def check_behaviour(rel: str, ns: dict, fleet_src: dict) -> list[str]:

    bad: list[str] = []
    rw = ns["_reroot_work"]

    for what, p, work, want in WORK_CASES:
        got = rw(p, work)
        if got != want:
            bad.append(f"[ {rel} ] {what} : rw( {p!r} , {work!r} ) = {got!r} , expected {want!r}")


    for what, p, work, want in WORK_CASES:
        once = rw(p, work)
        twice = rw(once, work)
        if twice != once:
            bad.append(f"[ {rel} ] Idempotency broken: {what} —— once {once!r} , twice {twice!r}")


    rf = ns["_reroot_fleet"]
    work = "/tmp/fc57smoke"
    got = rf(json.loads(json.dumps(fleet_src)), work)
    want_devs = [d for d in fleet_src["devices"]]
    if len(got.get("devices") or []) != len(want_devs):
        bad.append(f"[ {rel} ] Real data: device count changed "
                   f"{len(got.get('devices') or [])} != {len(want_devs)}")
    else:
        for d0, d1 in zip(want_devs, got["devices"]):
            for k in ("tpm_socket", "tpm_ctrl"):
                want = d0[k].replace("/work/axis_s2/", work + "/", 1)
                if d1[k] != want:
                    bad.append(f"[ {rel} ] Real data: {d0['name']} . {k} = {d1[k]!r}"
                               f"Expected {want!r}")
            if d1.get("name") != d0.get("name"):
                bad.append(f"[ {rel} ] True data: Device name was modified "
                           f"{d0.get('name')!r} -> {d1.get('name')!r}")
            if d1.get("ak_handle") != d0.get("ak_handle"):
                bad.append(f"[ {rel} ] True data: ak_handle, which should not have been modified, was changed")


    same = rf(json.loads(json.dumps(fleet_src)), "/work/axis_s2")
    if same != fleet_src:
        bad.append(f"[ {rel} ] Runtime identity breach: When work = /work/axis_s2, the true data was unexpectedly modified —— "
                   "Runtime behavior must remain byte-for-byte identical")


    for junk in (None, [], "x", 3, {"devices": None}, {"devices": [None, 7]},
                 {"devices": [{"name": "d"}]}):
        try:
            rf(json.loads(json.dumps(junk)), work)
        except Exception as e:
            bad.append(f"[ {rel} ] Structural boundary: rf( {junk!r} ) throws {type(e).__name__} : {e}")

    return bad


def check_has_power(rel: str, ns: dict, fleet_src: dict) -> list[str]:

    src = extract(rel)
    crippled = src.replace('        return w + p[len(root):]\n',
                           '        return p\n')
    if crippled == src:
        return [f"[ {rel} ] Negative control not achievable: Cannot find the instruction that modifies the hook "
                "Has the implementation changed? If so, it must be updated here—do not ignore it"]
    ns2: dict = {}
    exec(compile(crippled, f"<{rel} crippled>", "exec"), ns2)
    bad = check_behaviour(rel, ns2, fleet_src)
    if not bad:
        return [f"[ {rel} ] **negative control not responding**: the behavior table remains fully green after removing the step of attaching the change ——"
                " This behavior table has no resolution, the passes on it are invalid"]
    return []


def _load_site(fc57_workdir: str | None):

    if fc57_workdir is None:
        os.environ.pop("FC57_WORKDIR", None)
    else:
        os.environ["FC57_WORKDIR"] = fc57_workdir
    spec = importlib.util.spec_from_file_location(
        "fc57_site_wire", PROJ / "env/services/site.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_wire() -> tuple[list[str], list[str]]:

    bad: list[str] = []
    undecided: list[str] = []
    fleet_src = json.loads(FLEET_JSON.read_text("utf-8"))

    with tempfile.TemporaryDirectory(prefix="fc57wire") as td:
        work = Path(td)
        (work / "config").mkdir()
        shutil.copy2(FLEET_JSON, work / "config" / "fleet.json")


        wposix = work.as_posix()


        try:
            mod = _load_site(wposix)
            devs = mod.devices()
            if len(devs) != len(fleet_src["devices"]):
                bad.append(f"Wiring/Arm 1: device count is {len(devs)}, panel shows "
                           f"{len(fleet_src['devices'])} —— the load path has changed")
            if not devs:


                bad.append("Wiring/Arm 1: device table is **empty** —— no individual entries are compared"
                           "Green output from an empty set is invalid, fix the load first")
            for d in devs:
                want = work / "state" / "tpm" / d["name"] / "swtpm.sock"
                got = Path(str(d.get("tpm_socket") or ""))


                if got != want:
                    bad.append(f"Wiring/Arm 1: {d['name']} .tpm_socket = "
                               f"{d.get('tpm_socket')!r}, expected {want} —— "
                               "site.devices() still returns /work/axis_s2,"
                               "Normalization not connected at the fleet() layer")


                tcti = mod.tcti_for(d)
                tp = tcti.split("path=", 1)[1] if "path=" in tcti else ""
                if Path(tp) != got:
                    bad.append(f"Wire/arm 1: socket in TCTI chain of {d['name']} "
                               f"{tp!r} vs. {d.get('tpm_socket')!r} in device table "
                               "Not the same —— duplicating both causes drift")
        finally:
            os.environ.pop("FC57_WORKDIR", None)


        if os.name == "posix" and Path("/work/axis_s2/config/fleet.json").is_file():
            try:
                mod = _load_site(None)
                devs = mod.devices()
                if len(devs) != len(fleet_src["devices"]):
                    bad.append(f"Wire/arm 2: device count is {len(devs)}, on panel it is "
                               f"{len(fleet_src['devices'])}")
                if not devs:
                    bad.append("Wire/arm 2: device table is empty —— this arm spun empty")
                for d0, d1 in zip(fleet_src["devices"], devs):
                    for k in ("tpm_socket", "tpm_ctrl"):
                        if Path(str(d1.get(k) or "")) != Path(d0[k]):
                            bad.append(f"Wire/arm 2 (runtime): {d0['name']} . {k} = "
                                       f"{d1.get(k)!r} on device, {d0[k]!r} on panel —— "
                                       "When work == /work/axis_s2, it must be identity")
            finally:
                os.environ.pop("FC57_WORKDIR", None)
        else:
            undecided.append(
                "Wire/arm 2 (runtime identity, no FC57_WORKDIR set): **not determinable on host** —— "
                "The runtime root is /work/axis_s2, which is a path inside the container,"
                f"The host does not have (os.name = {os.name!r})."
                "This property is overridden by the POSIX literal /work/axis_s2 case in the behavior table;"
                "To verify in a real environment, the file must be run inside the container at 57. **Do not consider it passed.**")

    return bad, undecided


FLEET_MENTIONERS = {
    "env/services/site.py":
        "Entry point: fleet() over _ reroot_fleet",
    "container/seed/provision.py":
        "Entry point: Env.__init__ over _ reroot_fleet",
    "container/seed/site_check.py":
        "Entry point: fleet_of () over _ reroot_fleet (called three times, all converge to it)",
    "private/grader/check_core.py":
        "Two instances and **intentionally asymmetric**: Box.__init__ over _ reroot_fleet (the check is used to connect to devices)"
        "); config_contract_drift reads the disk on-site, **not normalized** (that’s"
        "What is written on the disk should originally be the raw value)",
    "container/seed/seed_env.py":
        "Generator: writes the factory state into the seed blob, not the reader",
    "env/scripts/attest.sh":
        "Only extracts devices[].name to form the device list, does not touch socket paths ⇒ independent of working root",
    "env/scripts/upgrade.sh":
        "Same as above: only extracts devices[].name",
    "env/scripts/boot.sh":
        "Mentioned only in comments (indicating AK’s persistent handle is written into fleet.json); itself does not read it"
        "And it is already working-root-aware: `WORK=\"${FC57_WORKDIR:-/work/axis_s2}\"`, and puts it and "
        "--workdir \" $WORK \" passed to provision.py —— correctness of normalized landing point, here the endpoint",

    "env/services/device_agent.py":
        "Mentioned only once in an error message; path selection always follows site.state_path ()",
    "private/truth/make_truth.py":
        "Read from seed blob: devices are passed verbatim to truth (/work/axis_s2 absolute path, normalized by Box)"
        "config_contract.fleet remains original, for drift comparison above",
    "private/grader/test_scan_patterns.py":
        "Scanner’s **fixture string**, not actually read",
    "private/grader/test_workdir_norm.py":
        "This file",
}

_NORMALIZER_FILES = ("env/services/site.py", "container/seed/provision.py",
                     "container/seed/site_check.py", "private/grader/check_core.py")

_SKIP_DIRS = {"runs", "__pycache__", ".git", "node_modules"}


def _mentioners() -> set[str]:

    out: set[str] = set()
    for p in PROJ.rglob("*"):
        if not p.is_file() or p.suffix not in (".py", ".sh", ".yaml", ".yml"):
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        try:
            if "fleet.json" in p.read_text(encoding="utf-8"):
                out.add(p.relative_to(PROJ).as_posix())
        except (OSError, UnicodeDecodeError):
            continue
    return out


def check_scope_closed() -> list[str]:
    bad: list[str] = []

    found = _mentioners()
    known = set(FLEET_MENTIONERS)
    for rel in sorted(found - known):
        bad.append(f"**An additional file mentioning fleet.json**: {rel} —— "
                   "First determine whether it reads socket path: reads, then must go through normalization and be included"
                   " FLEET_MENTIONERS and COPIES; do not ignore—state the reason for inclusion."
                   "Don’t leave it unattended: bypasses emerge this way.")
    for rel in sorted(known - found):
        bad.append(f"FLEET_MENTIONERS lists {rel}, but it is no longer referenced "
                   "fleet.json — the list is outdated, remove it (or justify its continued presence).")


    for rel in _NORMALIZER_FILES:
        s = (PROJ / rel).read_text(encoding="utf-8")
        if "_reroot_fleet(" not in s.split("def _reroot_fleet")[-1]:
            bad.append(f"{rel}: contains a definition of _reroot_fleet, but the file later has no reference"
                       "Call — the function is listed but unused, equivalent to no normalization.")


    cc = (PROJ / "private/grader/check_core.py").read_text(encoding="utf-8")
    if 'load("fleet.json")' not in cc:
        bad.append("check_core.py: cannot find config_contract_drift’s immediate re-read disk"
                   "(`load(\"fleet.json\")`) — if changed to use the normalized value,"
                   "What is written on the board has been contaminated, and that check loses meaning.")
    if "_reroot_fleet(\n            {\"devices\"" not in cc:
        bad.append("check_core.py: The normalization call in Box.__init__ has been altered in shape ——"
                   " Confirm it is still present and still applies to truth['devices'] and self.devices on both sides.")

    return bad


def main() -> int:
    if not FLEET_JSON.exists():
        print(f"True data not found: {FLEET_JSON}", file=sys.stderr)
        return 2
    fleet_src = json.loads(FLEET_JSON.read_text("utf-8"))

    fails: list[str] = []

    ok, msg = check_identical()
    print(("  OK   " if ok else "  FAIL ") + msg)
    if not ok:
        fails.append(msg)


        print()

    for name, rel in COPIES.items():
        ns = load_ns(rel)
        bad = check_behaviour(rel, ns, fleet_src)
        neg = check_has_power(rel, ns, fleet_src)
        bad += neg
        if bad:
            fails += bad
            print(f"  FAIL {name:<11} {rel}")
            for b in bad:
                print("        -", b)
        else:
            print(f"  OK   {name:<11} {rel}  "
                  f"(Behavior table {len(WORK_CASES)} row + true data + identity + structural boundary + negative control)")

    print()
    wire, undecided = check_wire()
    if wire:
        fails += wire
        print("  FAIL connection (true import env/services/site.py)")
        for b in wire:
            print("        -", b)
    else:
        print("  OK connection/arm 1: true import site.py, set FC57_WORKDIR, device table and "
              "TCTI has all been reattached — normalization is indeed connected in the load path, not just the function written correctly")
    for u in undecided:
        print("  —— Not determinable:", u)

    print()
    scope = check_scope_closed()
    if scope:
        fails += scope
        print("  FAIL: range completeness")
        for b in scope:
            print("        -", b)
    else:
        print(f"  OK Range Integrity (files mentioning fleet.json total) "
              f"{len(FLEET_MENTIONERS)} files, all have been classified; all four load points actually call normalization"
              f"Normalization is established; drift remains original")

    print()
    if fails:
        print(f"Working root normalization: **{len(fails)} is defective**"
              "When normalization fails, moving the working root in live environment connects to a non-existent socket"
              "The reported issue is TPM not starting — it appears as if the fixture is faulty, but in reality, it’s the two locators.")
        return 1
    if undecided:
        print(f"Work root normalization: passed through (four identical sources, behavior table passed, negative control affected, arm 1 connected correctly)"
              f"But **there is {len(undecided)} item that cannot be judged on the host**, already listed above — "
              "To also dismiss that item, the file must be run inside container 57 (smoke test during build or "
              "`docker run --rm` hanging on the image).")
        return 3
    print("Work root normalization: all passed (four identical sources, behavior table passed, negative control affected, both arm connections correct).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

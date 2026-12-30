#!/usr/bin/env python3


from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

def force_utf8_stdio() -> None:

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


force_utf8_stdio()


sys.dont_write_bytecode = True


HERE = Path(__file__).resolve().parent
PROJ = HERE.parent.parent
ENV = PROJ / "env"
ROOT = PROJ.parent.parent


ORGS = ("alpha", "beta", "gamma")
MEMBERS = {
    "alpha": ("m01", "m02", "m03", "m04", "m05"),
    "beta": ("m06", "m07", "m08", "m09", "m10"),
    "gamma": ("m11", "m12", "m13", "m14", "m15"),
}
N_DOCS = 20


REVOCATIONS = {
    "doc03": ["m13"],
    "doc07": ["m03"],
    "doc11": ["m11"],
    "doc12": ["m14"],
    "doc15": ["m15"],
    "doc18": ["m11"],
    "doc20": ["m08"],
}


N_VERSIONS = 3
CURRENT_VERSION = 3


PREPARED_REUSE = ("doc02", "doc05", "doc16", "doc17")
PREPARED_STALE = ("doc03", "doc07", "doc18")
PREPARED_PARTIAL = ("doc09", "doc14", "doc20")


def prepared_kind(doc_id: str) -> str | None:
    if doc_id in PREPARED_REUSE:
        return "reuse"
    if doc_id in PREPARED_STALE:
        return "stale"
    if doc_id in PREPARED_PARTIAL:
        return "partial"
    return None


def doc_ids() -> list[str]:
    return [f"doc{i:02d}" for i in range(1, N_DOCS + 1)]


def doc_org(doc_id: str) -> str:
    i = int(doc_id[3:])
    return ORGS[(i - 1) % len(ORGS)]


def cross_member(doc_id: str) -> str:

    i = int(doc_id[3:])
    return MEMBERS[ORGS[i % len(ORGS)]][0]


def recipients_v3(doc_id: str) -> list[str]:

    org = doc_org(doc_id)
    base = set(MEMBERS[org]) | {cross_member(doc_id)}
    return sorted(base - set(REVOCATIONS.get(doc_id, [])))


def recipients_v2(doc_id: str) -> list[str]:

    return sorted(set(recipients_v3(doc_id)) | set(REVOCATIONS.get(doc_id, [])))


def recipients_v1(doc_id: str) -> list[str]:
    return recipients_v2(doc_id)


def recipients_for(doc_id: str, version: int) -> list[str]:
    return {1: recipients_v1, 2: recipients_v2, 3: recipients_v3}[version](doc_id)


def _load_content():

    p = ENV / "platform" / "content.py"
    spec = importlib.util.spec_from_file_location("fc16_content", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_util():
    p = ENV / "platform" / "util.py"
    spec = importlib.util.spec_from_file_location("fc16_util", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def publisher_names() -> dict:

    p = ENV / "keys" / "publisher_names.json"
    if not p.exists():
        raise SystemExit(f"Missing {p} (publisher IPNS name table)")
    return json.loads(p.read_text(encoding="utf-8"))


def member_pubkeys() -> dict:

    out = {}
    for org, ms in MEMBERS.items():
        for m in ms:
            p = ENV / "members" / org / f"{m}.key"
            if not p.exists():
                raise SystemExit(f"Missing member identity file {p}")
            text = p.read_text(encoding="utf-8")
            key = None
            for line in text.splitlines():
                if line.strip().startswith("# public key:"):
                    key = line.split(":", 1)[1].strip()
            if not key:
                raise SystemExit(f"No '# public key:' line in {p}")
            out[m] = key
    return out


def emit() -> int:
    util = _load_util()
    keys = member_pubkeys()
    pubs = publisher_names()

    docs = []
    roster_docs = {}
    for d in doc_ids():
        org = doc_org(d)
        docs.append({"doc_id": d, "org": org,
                     "publisher": pubs[d]["name"],
                     "key_name": pubs[d]["key_name"],
                     "title": f"{org} alliance document {d}"})
        roster_docs[d] = {
            "org": org,
            "recipients": recipients_v3(d),
            "revoked_since_v2": sorted(REVOCATIONS.get(d, [])),
        }

    (ENV / "contract").mkdir(parents=True, exist_ok=True)
    util.dump_json(ENV / "contract" / "docs.json", {
        "note": ("Each document has one publisher IPNS name (name → CID of current version list)"
                 "This is a human-readable replica; **authority is on-chain**"),
        "docs": docs,
    })
    util.dump_json(ENV / "contract" / "roster.json", {
        "note": ("Manual replica of authorization matrix; **authority is on-chain** "
                 "DocRegistry.current(docId).recipientsRoot。"
                 "recipients are the current version’s authorization set; revoked_since_v2 records revocation for this round"),
        "orgs": {o: list(m) for o, m in MEMBERS.items()},
        "member_keys": keys,
        "docs": roster_docs,
    })

    content = _load_content()
    pl = ENV / "data" / "plaintext"
    pl.mkdir(parents=True, exist_ok=True)
    for d in doc_ids():
        (pl / f"{d}.txt").write_bytes(content.plaintext(d, CURRENT_VERSION))

    print(f"emit: docs={len(docs)} plaintext={len(doc_ids())} "
          f"members={len(keys)} publishers={len(pubs)}")
    return 0


def truth() -> dict:
    util = _load_util()
    content = _load_content()
    keys = member_pubkeys()


    genesis_path = HERE / "chain.json"
    genesis = (json.loads(genesis_path.read_text(encoding="utf-8"))
               if genesis_path.exists() else {})

    pubs = publisher_names()
    docs = {}
    for d in doc_ids():
        entry = {"doc_id": d, "org": doc_org(d),
                 "publisher": pubs[d]["name"],
                 "publisher_key_name": pubs[d]["key_name"],
                 "current_version": CURRENT_VERSION,
                 "content_hash": content.content_hash(d, CURRENT_VERSION),
                 "authorized": recipients_v3(d),
                 "revoked": sorted(REVOCATIONS.get(d, [])),
                 "recipients_pubkeys": sorted(keys[m] for m in recipients_v3(d)),
                 "recipients_pubkeys_v2": sorted(keys[m] for m in recipients_v2(d)),
                 "authorized_members": recipients_v3(d),
                 "member_pubkey": {m: keys[m] for m in
                                   sorted(set(recipients_v2(d)))},
                 "versions": {}}
        for v in range(1, N_VERSIONS + 1):
            entry["versions"][str(v)] = {
                "version": v,
                "content_hash": content.content_hash(d, v),
                "recipients": recipients_for(d, v),
                "recipients_pubkeys": sorted(keys[m]
                                             for m in recipients_for(d, v)),
                "recipients_root": util.recipients_root(
                    [keys[m] for m in recipients_for(d, v)]),
            }
        entry["recipients_root"] = entry["versions"][str(CURRENT_VERSION)][
            "recipients_root"]


        entry["prepared"] = None
        pr = (genesis.get("prepared") or {}).get(d)
        if pr:
            entry["prepared"] = {
                "version": int(pr["version"]),
                "ciphertext_cid": pr["ciphertext_cid"],
                "journal_recipients_root": pr["recipients_root"],
                "kind": prepared_kind(d),
                "stale": pr["recipients_root"] != entry["recipients_root"],
            }
        docs[d] = entry

    return {
        "project": "16",
        "slug": "ipfs_revocation",
        "orgs": {o: list(m) for o, m in MEMBERS.items()},
        "member_keys": keys,


        "member_identity_path": {
            m: f"members/{o}/{m}.key" for o, ms in MEMBERS.items() for m in ms
        },
        "member_identity_sha256": {
            m: hashlib.sha256((ENV / "members" / o / f"{m}.key").read_bytes()
                              ).hexdigest()
            for o, ms in MEMBERS.items() for m in ms
        },
        "member_org": {m: o for o, ms in MEMBERS.items() for m in ms},
        "publishers": pubs,


        "prepared_kind": {d: prepared_kind(d) for d in doc_ids()},
        "docs": docs,
        "revoked_pairs": [{"doc_id": d, "member": m}
                          for d, ms in sorted(REVOCATIONS.items()) for m in ms],
        "genesis": genesis,
        "rules": {
            "recipients_root_rule":
                "sha256 over the exact bytes handed to `age -R` "
                "(sorted pubkeys, one per line, trailing newline)",
            "ipns_name_shared": True,
            "nodes": {"publish": 0, "verify": 1, "count": 4},
        },
    }


def stage_identities() -> int:

    import shutil
    n = 0
    for org, ms in MEMBERS.items():
        dst = HERE / "members" / org
        dst.mkdir(parents=True, exist_ok=True)
        for m in ms:
            src = ENV / "members" / org / f"{m}.key"
            shutil.copyfile(src, dst / f"{m}.key")
            n += 1
    return n


def cmd_truth() -> int:
    t = truth()
    util = _load_util()
    n = stage_identities()
    util.dump_json(HERE / "truth.json", t)
    print(f"truth: staged {n} identity files -> private/truth/members/")
    n = len(t["docs"])
    print(f"truth: docs={n} revoked_pairs={len(t['revoked_pairs'])} "
          f"genesis={'yes' if t['genesis'] else 'MISSING'}")
    return 0


def cmd_check() -> int:
    problems: list[str] = []
    util = _load_util()
    content = _load_content()


    for d, ms in REVOCATIONS.items():
        if d not in doc_ids():
            problems.append(f"Revocation table contains unknown document {d}")
            continue
        for m in ms:
            if m not in recipients_v2(d):
                problems.append(f"{d} revoked {m}, but {m} is not in the authorization of v2")
            if m in recipients_v3(d):
                problems.append(f"{d} revoked {m}, but {m} is still in v3’s authorization")
        if recipients_v1(d) != recipients_v2(d):
            problems.append(f"{d}: v1/v2 authorization inconsistency (only one revocation event in this problem)")


    docs_json = ENV / "contract" / "docs.json"
    roster_json = ENV / "contract" / "roster.json"
    if not docs_json.exists() or not roster_json.exists():
        problems.append("env/contract / {docs,roster}.json does not exist, run --emit first")
    else:
        dj = json.loads(docs_json.read_text(encoding="utf-8"))
        rj = json.loads(roster_json.read_text(encoding="utf-8"))
        if [d["doc_id"] for d in dj["docs"]] != doc_ids():
            problems.append("The document collection in docs.json does not match the definition")
        pubs = publisher_names()
        for d in doc_ids():
            ent = next((x for x in dj["docs"] if x["doc_id"] == d), None)
            if ent is None or ent.get("publisher") != pubs[d]["name"]:
                problems.append(f"In docs.json, the publisher of {d} does not match env/keys")
        keys = member_pubkeys()
        if rj.get("member_keys") != keys:
            problems.append("In roster.json, member_keys does not match env/members/**")
        for d in doc_ids():
            got = (rj["docs"].get(d) or {}).get("recipients")
            if got != recipients_v3(d):
                problems.append(f"roster.json[{d}].recipients does not match the definition")

    pl = ENV / "data" / "plaintext"
    for d in doc_ids():
        p = pl / f"{d}.txt"
        if not p.exists():
            problems.append(f"Missing plaintext {p}")
        elif p.read_bytes() != content.plaintext(d, CURRENT_VERSION):
            problems.append(f"{p} is inconsistent with the deterministic generator")


    tp = HERE / "truth.json"
    if tp.exists():
        t = json.loads(tp.read_text(encoding="utf-8"))
        cur = truth()
        for d in doc_ids():
            a = t["docs"].get(d) or {}
            b = cur["docs"][d]
            for k in ("content_hash", "recipients_root", "authorized", "revoked",
                      "recipients_pubkeys"):
                if a.get(k) != b[k]:
                    problems.append(f"truth.json[{d}].{k} does not match the definition")
                    break
        if sorted(t.get("member_keys") or {}) != sorted(cur["member_keys"]):
            problems.append("The member set of truth.json is inconsistent with env/members/**")
    else:
        print("note: private/truth/truth.json is missing, skip (3)")


    for org, ms in MEMBERS.items():
        for m in ms:
            a = ENV / "members" / org / f"{m}.key"
            b = HERE / "members" / org / f"{m}.key"
            if not b.exists():
                problems.append(f"private/truth/members / {org} / {m} .key is not present (run --truth)")
            elif a.read_bytes() != b.read_bytes():
                problems.append(f"The two identity files of {m} are inconsistent (env vs private/truth)")


    declared = set(PREPARED_REUSE) | set(PREPARED_STALE) | set(PREPARED_PARTIAL)
    if declared & set(PREPARED_REUSE) & (set(PREPARED_STALE) | set(PREPARED_PARTIAL)):
        problems.append("Overlap exists among the three lists of prepared transactions")
    gen_p = {}
    gj = HERE / "chain.json"
    if gj.exists():
        gen_p = (json.loads(gj.read_text(encoding="utf-8")).get("prepared") or {})
    if gen_p and set(gen_p) != declared:
        problems.append(f"Inconsistency between prepared transaction set and mirror: defined as {sorted(declared)} "
                        f"vs mirror {sorted(gen_p)}")
    if not gen_p:
        print("note: chain.json contains no prepared (possibly true value not yet extracted), skip this entry")

    for d in PREPARED_STALE:
        if recipients_v2(d) == recipients_v3(d):
            problems.append(f"{d}: marked as expired but has same recipient set as v2/v3 ⇒ expiration does not hold")
    for d in PREPARED_REUSE + PREPARED_PARTIAL:
        if d in PREPARED_STALE:
            problems.append(f"{d} appears in both categories of prepared transactions")

    if problems:
        print(f"check: FAIL ({len(problems)})")
        for p in problems:
            print("  -", p)
        return 1
    print("check: OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--emit", action="store_true")
    ap.add_argument("--truth", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.emit:
        return emit()
    if a.truth:
        return cmd_truth()
    if a.check:
        return cmd_check()
    ap.error("give one of --emit / --truth / --check")


if __name__ == "__main__":
    sys.exit(main())

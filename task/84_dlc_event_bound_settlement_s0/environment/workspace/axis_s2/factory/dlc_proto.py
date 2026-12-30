from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from embit import ec

PROTO_VERSION = "fc84-dlc-lite-1"


class ProtoError(Exception):
    pass


def load_keys(work) -> dict:
    p = Path(work) / "factory" / "keys.json"
    return json.loads(p.read_text("utf-8"))


def oracle_pub(work) -> str:
    return load_keys(work)["oracle"]["pubkey"]


def escrow_pub(work) -> str:
    return load_keys(work)["escrow"]["pubkey"]


def announcement_digest(oracle_id: str, ann: dict) -> bytes:
    outs = ",".join(f"{o['code']}:{o['label']}" for o in ann.get("outcomes", []))
    msg = (f"fc84-ann|{oracle_id}|{ann.get('event_id','')}|{ann.get('title','')}"
           f"|{outs}|{ann.get('nonce','')}")
    return hashlib.sha256(msg.encode("utf-8")).digest()


def verify_announcement(oracle_pubkey_xonly_hex: str, oracle_id: str, ann: dict) -> bool:

    try:
        pk = ec.PublicKey.from_xonly(bytes.fromhex(oracle_pubkey_xonly_hex))
        sig = ec.SchnorrSig.parse(bytes.fromhex(ann["sig"]))
        return bool(pk.schnorr_verify(sig, announcement_digest(oracle_id, ann)))
    except Exception:
        return False


def attestation_digest(event_id: str, outcome_code: int) -> bytes:
    return hashlib.sha256(
        f"fc84-att|{event_id}|{int(outcome_code)}".encode("utf-8")).digest()


def oracle_attest(work, event_id: str, outcome_code: int) -> dict:

    sk = ec.PrivateKey(bytes.fromhex(load_keys(work)["oracle"]["seckey"]))
    sig = sk.schnorr_sign(attestation_digest(event_id, int(outcome_code)))
    return {"event_id": event_id, "outcome_code": int(outcome_code),
            "sig": sig.serialize().hex()}


def verify_attestation(oracle_pubkey_xonly_hex: str, att: dict) -> bool:
    try:
        pk = ec.PublicKey.from_xonly(bytes.fromhex(oracle_pubkey_xonly_hex))
        sig = ec.SchnorrSig.parse(bytes.fromhex(att["sig"]))
        return bool(pk.schnorr_verify(
            sig, attestation_digest(att["event_id"], int(att["outcome_code"]))))
    except Exception:
        return False


def escrow_digest(cid: str, outpoint: str, bound) -> bytes:
    return hashlib.sha256(
        f"fc84-esc|{cid}|{outpoint}|{bound}".encode("utf-8")).digest()


def escrow_sign(work, cid: str, outpoint: str, bound) -> str:
    sk = ec.PrivateKey(bytes.fromhex(load_keys(work)["escrow"]["seckey"]))
    return sk.sign(escrow_digest(cid, outpoint, bound)).serialize().hex()


def verify_escrow(escrow_pubkey_sec_hex: str, cid: str, outpoint: str, bound,
                  sig_hex: str) -> bool:
    try:
        pk = ec.PublicKey.parse(bytes.fromhex(escrow_pubkey_sec_hex))
        sig = ec.Signature.parse(bytes.fromhex(sig_hex))
        return bool(pk.verify(sig, escrow_digest(cid, outpoint, bound)))
    except Exception:
        return False


def new_chain(height: int) -> dict:
    return {"protocol_version": PROTO_VERSION, "height": int(height),
            "seq": 0, "funding": {}, "spends": [], "spent": {}}


def chain_path(work) -> Path:
    return Path(work) / "state" / "chain.json"


def load_chain(work) -> dict:
    p = chain_path(work)
    if not p.exists():
        raise ProtoError(f"Chain state does not exist: {p}")
    return json.loads(p.read_text("utf-8"))


def save_chain(work, chain: dict) -> None:
    p = chain_path(work)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(chain, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    os.replace(tmp, p)


def is_spent(chain: dict, cid: str) -> str | None:
    return (chain.get("spent") or {}).get(cid)


def funding_of(chain: dict, cid: str) -> dict | None:
    return (chain.get("funding") or {}).get(cid)


def fund(chain: dict, cid: str, value: int) -> dict:

    if cid in chain["funding"]:
        raise ProtoError(f"Contract {cid} already has fund output")
    if int(value) < 1:
        raise ProtoError("Amount must be positive")
    chain["seq"] = int(chain.get("seq", 0)) + 1
    outpoint = f"{cid}-{chain['seq']}:0"
    chain["funding"][cid] = {"cid": cid, "outpoint": outpoint,
                             "value": int(value), "confirmed_at": int(chain["height"])}
    return chain["funding"][cid]


def advance(chain: dict, count: int = 1) -> dict:
    chain["height"] = int(chain["height"]) + max(1, int(count))
    return {"height": chain["height"]}


def spend_cet(chain: dict, cid: str, cet: dict, att: dict,
              oracle_pubkey_xonly_hex: str, escrow_pubkey_sec_hex: str) -> dict:

    f = funding_of(chain, cid)
    if f is None:
        raise ProtoError(f"Contract {cid} has no fund output (fund first)")
    if is_spent(chain, cid):
        raise ProtoError(f"Funds of contract {cid} have been spent by {is_spent(chain, cid)}")
    if not verify_attestation(oracle_pubkey_xonly_hex, att):
        raise ProtoError("Oracle proof verification failed")
    if int(att["outcome_code"]) != int(cet["bound_code"]):
        raise ProtoError("Proof result code does not match CET lock result code")
    if str(att["event_id"]) != str(cet["event_id"]):
        raise ProtoError("Proof event ID does not match CET lock event")
    if not verify_escrow(escrow_pubkey_sec_hex, cid, f["outpoint"],
                         cet["bound_code"], cet["escrow_sig"]):
        raise ProtoError("CET custody signature verification failed")
    alice, bob, fee = int(cet["alice"]), int(cet["bob"]), int(cet["fee"])
    if alice < 0 or bob < 0 or fee < 0 or (alice + bob + fee) != int(f["value"]):
        raise ProtoError(
            f"Amount conservation violated: {alice} + {bob} + {fee} != Funds {f['value']}")
    chain["seq"] = int(chain.get("seq", 0)) + 1
    spend = {"cid": cid, "kind": "cet", "event_id": cet["event_id"],
             "outcome_code": int(cet["bound_code"]), "alice": alice, "bob": bob,
             "fee": fee, "height": int(chain["height"]), "txid": f"cet-{chain['seq']}"}
    chain["spends"].append(spend)
    chain["spent"][cid] = "cet"
    return spend


def spend_refund(chain: dict, cid: str, refund: dict,
                 escrow_pubkey_sec_hex: str) -> dict:

    f = funding_of(chain, cid)
    if f is None:
        raise ProtoError(f"Contract {cid} has no fund output (fund first)")
    if is_spent(chain, cid):
        raise ProtoError(f"Funds of contract {cid} have been spent by {is_spent(chain, cid)}")
    if int(chain["height"]) < int(refund["locktime"]):
        raise ProtoError(
            f"Refund not yet expired: height {chain['height']} < locktime {refund['locktime']}")
    if not verify_escrow(escrow_pubkey_sec_hex, cid, f["outpoint"], "refund",
                         refund["escrow_sig"]):
        raise ProtoError("Refund custody signature verification fails")
    alice, bob, fee = int(refund["alice"]), int(refund["bob"]), int(refund["fee"])
    if alice < 0 or bob < 0 or fee < 0 or (alice + bob + fee) != int(f["value"]):
        raise ProtoError(
            f"Amount conservation violated: {alice} + {bob} + {fee} != Funds {f['value']}")
    chain["seq"] = int(chain.get("seq", 0)) + 1
    spend = {"cid": cid, "kind": "refund", "event_id": None, "outcome_code": None,
             "alice": alice, "bob": bob, "fee": fee,
             "height": int(chain["height"]), "txid": f"ref-{chain['seq']}"}
    chain["spends"].append(spend)
    chain["spent"][cid] = "refund"
    return spend

import json
from pathlib import Path


def wire_errors(events, result=None):
    issues = []
    aliases = {"prepared": "prepare", "published": "publish", "sealed": "seal", "superseded": "supersede"}
    fence = "txid plan_digest generation parent_root fence_token"
    certificate = fence + " cohorts decision_root"
    receipt = certificate + " seal_root commit_checks commit_root"

    def require(obj, path, fields):
        if not isinstance(obj, dict):
            issues.append(path + " is missing an object with the expected fields " + fields)
            return {}
        for field in fields.split():
            if obj.get(field) is None:
                issues.append(path + "." + field + " is missing or empty")
        return obj

    def axis_rows(value, path, prepared=False):
        if not isinstance(value, list) or len(value) != 2:
            issues.append(path + " must be a two-element array")
            return
        for i, axis in enumerate(("axis_s1", "axis_s2")):
            sub = path + "[" + str(i) + "]"
            row = require(value[i], sub, "axis delivery_digest" + (" file_count" if prepared else ""))
            if row.get("axis") != axis:
                issues.append(sub + ".axis must be " + axis)

    def inner(data, path, key, fields):
        for name in fields.split():
            if name != "txid" and name in data:
                issues.append(path + "." + name + " is misplaced. Expected " + path + "." + key + "." + name)
        value = require(data.get(key), path + "." + key, fields)
        if "txid" in value and value["txid"] != data.get("txid"):
            issues.append(path + "." + key + ".txid does not match " + path + ".txid")
        return value

    def final(value, path):
        axis_rows(value.get("cohorts"), path + ".cohorts", True)
        axis_rows(value.get("commit_checks"), path + ".commit_checks")

    if not events:
        issues.append("state/journal.jsonl has no records")
    for num, event in enumerate(events, 1):
        src = "L" + str(num) + " $"
        row = require(event, src, "seq prev kind data hash")
        raw = row.get("kind")
        if not isinstance(raw, str):
            issues.append(src + ".kind must be a string")
            continue
        kind = aliases.get(raw, raw)
        path = src + ".data"
        data = require(row.get("data"), path, "txid")
        if kind == "begin":
            require(data, path, fence)
        elif kind == "supersede":
            require(data, path, "by_txid by_generation")
        elif kind == "prepare":
            require(data, path, "axis")
            sub = require(data.get("receipt"), path + ".receipt", "axis delivery_digest file_count")
            if sub.get("axis") != data.get("axis"):
                issues.append(path + ".receipt.axis does not match " + path + ".axis")
        elif kind == "decision":
            cert = inner(data, path, "certificate", certificate)
            axis_rows(cert.get("cohorts"), path + ".certificate.cohorts", True)
        elif kind == "publish":
            require(data, path, "axis delivery_digest")
        elif kind == "seal":
            seal = inner(data, path, "seal", "txid generation fence_token decision_root rounds seal_root")
            rounds = seal.get("rounds")
            if not isinstance(rounds, list) or len(rounds) != 2:
                issues.append(path + ".seal.rounds must be an array of two rounds")
            else:
                for i, rnd in enumerate(rounds):
                    axis_rows(rnd, path + ".seal.rounds[" + str(i) + "]")
        elif kind == "commit":
            final(inner(data, path, "receipt", receipt), path + ".receipt")
        elif kind not in ("conflict", "rejected", "quarantine"):
            issues.append(src + ".kind is unrecognized")
        if len(issues) >= 20:
            break
    if result is not None:
        value = require(result, "stdout $", "ok status receipt")
        for root in ("decision_root", "seal_root", "commit_root"):
            if root in value:
                issues.append("stdout $." + root + " is misplaced. Expected $." + "receipt." + root)
        final(require(value.get("receipt"), "stdout $.receipt", receipt), "stdout $.receipt")
        if value.get("ok") is not True or value.get("status") != "committed":
            issues.append("stdout $.ok or $.status does not indicate a successful commit")
    return issues[:24]


def unique_object(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("Duplicate JSON field " + k)
        obj[k] = v
    return obj


if __name__ == "__main__":
    import argparse
    cli = argparse.ArgumentParser()
    cli.add_argument("journal", nargs="?", default="/work/joint/state/journal.jsonl")
    cli.add_argument("--apply-output")
    args = cli.parse_args()
    try:
        events = []
        for n, line in enumerate(Path(args.journal).read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                try:
                    events.append(json.loads(line, object_pairs_hook=unique_object))
                except ValueError as exc:
                    raise ValueError("L" + str(n) + " " + str(exc)) from exc
        result = None
        if args.apply_output:
            last = Path(args.apply_output).read_text(encoding="utf-8").splitlines()[-1]
            result = json.loads(last, object_pairs_hook=unique_object)
            if not isinstance(result, dict):
                raise ValueError("stdout $ must be an object")
        errors = wire_errors(events, result)
    except (ValueError, OSError, IndexError, RecursionError) as exc:
        errors = [str(exc)]
    print(json.dumps({"shape_ok": not errors, "errors": errors}, ensure_ascii=False))
    raise SystemExit(int(bool(errors)))

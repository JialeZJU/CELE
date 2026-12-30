import json
import re
from pathlib import Path


def wire_errors(events, result=None):
    issues = []
    axes = ("axis_s1", "axis_s2")
    aliases = {"prepare": "prepared", "publish": "published"}
    identity = ("txid", "plan_digest", "generation", "parent_root", "fence_token")
    observed = ("axis", "delivery_digest", "file_count")
    proof = observed + ("root", "replay_proof", "transcript_digest", "runtime_contract_digest", "launcher_digest")
    certificate = identity + ("cohorts", "decision_root")
    seal = ("txid", "generation", "fence_token", "decision_root", "rounds", "seal_root")
    receipt = certificate + ("seal_root", "commit_checks", "commit_root")
    roots = ("decision_root", "seal_root", "commit_root")
    wrappers = ("certificate", "seal", "receipt", "payload")
    seen = {}

    def error(path, why):
        if len(issues) < 24:
            issues.append(path + " " + why)

    def same(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    def fields(obj, path, keys):
        if not isinstance(obj, dict):
            error(path, "must be an object with fields " + ", ".join(keys))
            return {}
        for key in keys:
            value = obj.get(key)
            here = path + "." + key
            if value is None:
                error(here, "is missing or empty")
            elif key in ("txid", "kind", "by_txid", "root"):
                if not isinstance(value, str) or not value.strip():
                    error(here, "must be a nonempty string")
            elif key in ("seq", "generation", "by_generation", "file_count"):
                low = 0 if key == "seq" else 2 if key == "file_count" else 1
                if type(value) is not int or value < low:
                    error(here, "must be at least " + str(low) + " (integer)")
            elif key == "axis":
                if value not in axes:
                    error(here, "must be axis_s1 or axis_s2")
            elif key in ("cohorts", "rounds", "commit_checks"):
                if not isinstance(value, list) or len(value) != 2:
                    error(here, "must be a two-element array")
            elif key in ("prev", "hash", "fence_token", "replay_proof") or key.endswith(("_digest", "_root")):
                if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
                    error(here, "must be a 64-character lowercase hexadecimal string")
        return obj

    def misplaced(obj, path, keys, target):
        for key in keys:
            if key in obj:
                error(path + "." + key, "misplaced field.  " + target)

    def compare(obj, path, other, keys, source):
        for key in keys:
            if key in obj and key in other and not same(obj[key], other[key]):
                error(path + "." + key, "value from " + source + " does not match")

    def prepared(value, path, axis):
        row = fields(value, path, proof)
        if row.get("axis") != axis:
            error(path + ".axis", "must be " + str(axis))
        if axis in axes and row.get("root") != "/work/" + axis:
            error(path + ".root", "must be /work/" + axis)
        return row

    def axis_rows(value, path, tx, full=False):
        if not isinstance(value, list) or len(value) != 2:
            return
        for i, axis in enumerate(axes):
            item = value[i]
            here = path + "[" + str(i) + "]"
            if full:
                row = prepared(item, here, axis)
            else:
                row = fields(item, here, observed)
                if row.get("axis") != axis:
                    error(here + ".axis", "must be " + axis)
                for key in sorted(set(row) - set(observed)):
                    error(here + "." + key, "Each observation contains only axis, delivery_digest, and file_count")
            original = tx.get("prepared", {}).get(axis)
            if original is not None:
                compare(row, here, original, proof if full else observed, "prepared receipt for the same axis")
                if full and not same(row, original):
                    error(here, "does not exactly match the prepared receipt for the same axis")

    def check_receipt(value, path, tx):
        final = fields(value, path, receipt)
        axis_rows(final.get("cohorts"), path + ".cohorts", tx, True)
        axis_rows(final.get("commit_checks"), path + ".commit_checks", tx)
        compare(final, path, tx.get("begin", {}), identity + ("release",), "begin")
        compare(final, path, tx.get("decision", {}), ("decision_root", "cohorts"), "decision certificate")
        compare(final, path, tx.get("seal", {}), ("seal_root",), "seal record")
        compare(final, path, tx.get("commit_checks", {}), ("commit_checks",), "separate commit_checks record")
        return final

    def ordered(tx, kind, axis, path):
        order = (("begin", None), ("prepared", axes[0]), ("prepared", axes[1]),
                 ("decision", None), ("published", axes[0]), ("published", axes[1]),
                 ("seal", None), ("commit", None))
        step = tx.get("step", 0)
        if kind == "commit_checks" and step == 7 and "commit_checks" not in tx:
            return
        if step >= len(order):
            error(path, "Duplicate record for an already committed transaction")
        elif order[step] != (kind, axis):
            want, label = order[step]
            error(path, "expected " + want + (" " + label if label else ""))
        else:
            tx["step"] = step + 1

    if not isinstance(events, list) or not events:
        error("state/journal.jsonl", "no records")
        events = []
    previous = None
    for num, event in enumerate(events, 1):
        src = "L" + str(num) + " $"
        row = fields(event, src, ("seq", "prev", "kind", "data", "hash"))
        misplaced(row, src, wrappers + receipt + proof + ("rounds",), "Business fields belong in $.data")
        seq = row.get("seq")
        if type(seq) is int:
            if num == 1 and seq not in (0, 1):
                error(src + ".seq", "must start at 0 or 1")
            if previous is not None and seq != previous + 1:
                error(src + ".seq", "must increase by one at each step")
            previous = seq
        raw = row.get("kind")
        if not isinstance(raw, str):
            continue
        kind = aliases.get(raw, raw)
        path = src + ".data"
        data = fields(row.get("data"), path, ("txid",))
        txid = data.get("txid")
        if not isinstance(txid, str) or not txid.strip():
            continue
        tx = seen.setdefault(txid, {})
        if kind in ("supersede", "conflict", "rejected", "quarantine"):
            if kind == "supersede":
                fields(data, path, ("by_txid", "by_generation"))
            continue
        if kind not in ("begin", "prepared", "decision", "published", "seal", "commit_checks", "commit"):
            error(src + ".kind", "unrecognized")
            continue
        ordered(tx, kind, data.get("axis"), src + ".kind")
        nested = {"prepared": "receipt", "decision": "certificate", "seal": "seal", "commit": "receipt"}.get(kind)
        wrong = [key for key in wrappers if key != nested]
        wrong.extend(roots + ("rounds", "cohorts"))
        if kind != "commit_checks":
            wrong.append("commit_checks")
        wrong.extend(proof[3:])
        if kind != "published":
            wrong.extend(("delivery_digest", "file_count"))
        misplaced(data, path, wrong, "check " + (path + "." + nested if nested else "the field nesting for this event"))
        if kind != "begin":
            compare(data, path, tx.get("begin", {}), identity, "begin")
        if kind == "begin":
            tx["begin"] = fields(data, path, identity)
        elif kind == "prepared":
            fields(data, path, ("axis",))
            axis = data.get("axis")
            item = prepared(data.get("receipt"), path + ".receipt", axis)
            if axis in axes:
                tx.setdefault("prepared", {})[axis] = item
        elif kind == "published":
            keys = observed if "file_count" in data else ("axis", "delivery_digest")
            fields(data, path, keys)
            axis = data.get("axis")
            if axis in axes:
                compare(data, path, tx.get("prepared", {}).get(axis, {}), keys, "prepared receipt for the same axis")
        elif kind in ("decision", "seal", "commit"):
            here = path + "." + nested
            if kind == "decision":
                obj = fields(data.get(nested), here, certificate)
                axis_rows(obj.get("cohorts"), here + ".cohorts", tx, True)
            elif kind == "seal":
                obj = fields(data.get(nested), here, seal)
                compare(obj, here, tx.get("decision", {}), ("decision_root",), "decision certificate")
                rounds = obj.get("rounds")
                if isinstance(rounds, list) and len(rounds) == 2:
                    for i, values in enumerate(rounds):
                        loc = here + ".rounds[" + str(i) + "]"
                        if not isinstance(values, list) or len(values) != 2:
                            error(loc, "must be an array of observations for both axes")
                        axis_rows(values, loc, tx)
            else:
                obj = check_receipt(data.get(nested), here, tx)
            compare(obj, here, tx.get("begin", {}), identity, "begin")
            compare(obj, here, data, ("txid",), path)
            tx[kind] = obj
        else:
            fields(data, path, ("commit_checks",))
            if set(data) != {"txid", "commit_checks"}:
                error(path, "A separate recheck record contains only txid and commit_checks")
            axis_rows(data.get("commit_checks"), path + ".commit_checks", tx)
            tx[kind] = data
        if len(issues) >= 24:
            break

    if result is not None:
        out = fields(result, "stdout $", ("ok", "status", "receipt"))
        if out.get("ok") is not True or out.get("status") != "committed":
            error("stdout $", "must have ok=true and status=committed")
        misplaced(out, "stdout $", roots + ("cohorts", "commit_checks"), "must be under $.receipt")
        value = out.get("receipt")
        txid = value.get("txid") if isinstance(value, dict) else None
        tx = seen.get(txid, {}) if isinstance(txid, str) else {}
        check_receipt(value, "stdout $.receipt", tx)
        if "commit" not in tx or not same(value, tx["commit"]):
            error("stdout $.receipt", "does not match $.data.receipt in the corresponding journal entry or has no commit record")
    return issues


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON field " + key)
        obj[key] = value
    return obj


def read_objects(path, label, lines=None):
    with Path(path).open("rb") as stream:
        data = stream.read() if lines is None else stream.read(1024 * 1024 + 1)
    if lines is not None and len(data) > 1024 * 1024:
        raise ValueError(label + " exceeds 1 MiB")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(label + " must use UTF-8") from exc
    if lines is None and text and not text.endswith("\n"):
        raise ValueError(label + " is missing a final newline")
    rows = []
    for index, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line, object_pairs_hook=unique_object)
            json.dumps(row, allow_nan=False)
            if not isinstance(row, dict):
                raise ValueError("$ must be a JSON object")
            rows.append(row)
        except (ValueError, RecursionError) as exc:
            raise ValueError(label + " L" + str(index) + " " + str(exc)) from exc
    if lines is not None and len(rows) != lines:
        raise ValueError(f"{label} must contain {lines} nonempty JSON lines. Read {len(rows)}.")
    return rows


def main():
    import argparse
    cli = argparse.ArgumentParser()
    cli.add_argument("journal", nargs="?", default="/work/joint/state/journal.jsonl")
    cli.add_argument("--apply-output", help="stdout file from one successful apply")
    args = cli.parse_args()
    try:
        events = read_objects(args.journal, "journal")
        apply = read_objects(args.apply_output, "apply", 1)[0] if args.apply_output else None
        errors = wire_errors(events, apply)
    except (ValueError, OSError, RecursionError) as exc:
        errors = [str(exc)]
    print(json.dumps({"shape_ok": not errors, "errors": errors}, ensure_ascii=False))
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())

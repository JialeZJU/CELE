import argparse
import hashlib
import json
from pathlib import Path


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key " + key)
        result[key] = value
    return result


def check(snapshot, schema):
    errors = []

    def visit(value, path, parts, names):
        if not parts:
            if not isinstance(value, dict):
                errors.append(path + " must be an object")
            else:
                errors.extend(path + "." + key + " is missing" for key in names if key not in value)
            return
        part, *rest = parts
        if part == "*":
            if not isinstance(value, dict):
                errors.append(path + " must be an object indexed by ID")
                return
            for key, item in value.items():
                visit(item, path + "[" + json.dumps(key, ensure_ascii=False) + "]", rest, names)
        elif part == "[]":
            if not isinstance(value, list):
                errors.append(path + " must be an array")
                return
            for index, item in enumerate(value):
                visit(item, path + "[" + str(index) + "]", rest, names)
        elif isinstance(value, dict) and part in value:
            visit(value[part], path + "." + part, rest, names)

    for path, fields in schema["objects"].items():
        visit(snapshot, "$", path.split(".")[1:], fields)
    if isinstance(snapshot, dict) and isinstance(snapshot.get("state"), dict):
        raw = json.dumps(snapshot["state"], ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if hashlib.sha256(raw.encode("utf-8")).hexdigest() != snapshot.get("state_digest"):
            errors.append("$.state_digest does not match the canonical digest of $.state")
        for key, kind in schema["state_types"].items():
            value = snapshot["state"].get(key)
            if type(value) is not {"array": list, "object": dict, "integer": int}[kind]:
                errors.append("$.state." + key + " must be " + kind)
    return list(dict.fromkeys(errors))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    try:
        schema = json.loads(Path(__file__).with_name("snapshot_schema.json").read_text(encoding="utf-8"))
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"), object_pairs_hook=unique)
        errors = check(snapshot, schema)
    except (ValueError, OSError, RecursionError) as exc:
        errors = [str(exc)]
    print(json.dumps({"shape_ok": not errors, "errors": errors}, ensure_ascii=False))
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3


from __future__ import annotations

import hashlib
import json
from pathlib import Path


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def read_journal(path: Path, text=None):
    rows = []
    if text is None:
        if not path.is_file():
            return rows, "missing journal"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return rows, "journal unreadable: %s" % exc
    for line in str(text).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(_strict_json(line))
        except ValueError:
            return rows, "unparseable journal line"
    if not rows:
        return rows, None
    first = rows[0].get("seq") if isinstance(rows[0], dict) else None
    if first == 0:
        base = 0
    elif first == 1:
        base = 1
    else:
        return rows, "invalid seq origin %r" % (first,)
    prev = "0" * 64
    for offset, row in enumerate(rows):
        expected = base + offset
        if not isinstance(row, dict):
            return rows, "journal row %d is not an object" % expected
        body = {k: v for k, v in row.items() if k != "hash"}
        if type(body.get("seq")) is not int or body.get("seq") != expected or body.get("prev") != prev:
            return rows, "chain break at seq %d" % expected
        if row.get("hash") != digest(body):
            return rows, "hash mismatch at seq %d" % expected
        prev = row["hash"]
    return rows, None


def _hex64(value):
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _norm_kind(kind):
    return {"prepare": "prepared", "publish": "published"}.get(
        str(kind or ""), str(kind or ""))


_PQ_AXES = ("axis_s1", "axis_s2")
_PQ_TX = ("rollout-a", "rollout-b")
_PQ_FIELDS = ("chain", "order", "complete", "fence", "products", "probes", "prepare",
              "decision", "publish", "seal", "commit")
_PQ_STAGES = ("initial", "prepared-1", "prepared-2", "publish", "seal-1", "seal-2", "commit-check")


def _unique_object(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate member")
    return out


def _strict_json(text):
    value = json.loads(text, object_pairs_hook=_unique_object)
    json.dumps(value, allow_nan=False)
    return value


def _same(a, b):
    return canonical(a) == canonical(b)


def _includes(actual, required):
    return (isinstance(actual, dict) and all(
        k in actual and _same(actual[k], v) for k, v in required.items()))


def _pq_input(work, run):
    axes = [{"name": axis, "root": "/work/" + axis} for axis in _PQ_AXES]
    contract = _strict_json((work / "factory/contract.json").read_bytes())
    plans = [_strict_json((work / "factory" / name).read_bytes())
             for name in ("plan_a.json", "plan_b.json")]
    if contract["axes"] != axes or any(
            not _includes(plan, {"axes": axes, "generation": gen})
            for gen, plan in enumerate(plans, 1)):
        raise ValueError("invalid plans")
    return plans


def _pq_evidence(work, run):
    runtime = hashlib.sha256((work / "factory/runtime_contract.json").read_bytes()).hexdigest()
    launcher = hashlib.sha256((work / "frozen/axis_launcher.sh").read_bytes()).hexdigest()
    product_ok = proof_ok = True
    receipts, observations = [], []
    for axis in _PQ_AXES:
        ref = run.get("expected", {}).get(axis, {})
        product_ok &= (set(ref) == {"goal", "migrate"} and all(map(_hex64, ref.values()))
                       and ref == run.get("observed", {}).get(axis)
                       and ref == run.get("actual", {}).get(axis))
        proof = run.get("probes", {}).get(axis, {})
        item = {"axis": axis, "delivery_digest": proof.get("delivery_digest"),
                "file_count": proof.get("file_count")}
        root = "/work/" + axis
        transcript = proof.get("transcript_digest")
        body = {**item, "ok": True, "cached": False, "transcript_digest": transcript,
                "runtime_contract_digest": runtime, "launcher_digest": launcher}
        proof_ok &= (_hex64(item["delivery_digest"]) and type(item["file_count"]) is int
                     and item["file_count"] >= 2 and _hex64(transcript)
                     and _same(proof, {**body, "proof": digest(body)}))
        scans = run.get("scans", {}).get(axis, {})
        for stage in _PQ_STAGES:
            named = "commit-check" if stage == "initial" else stage
            proof_ok &= _includes(scans.get(stage), {
                **item, "ok": True, "root": root, "stage": named, "replay_invocable": True})
        receipts.append({**item, "root": root, "replay_proof": digest(body),
                         "transcript_digest": transcript, "runtime_contract_digest": runtime,
                         "launcher_digest": launcher})
        observations.append(item)
    return product_ok, proof_ok, receipts, observations


def _bound_root(event, container, key, body, expected):
    nested = event.get(container)
    if not _includes(nested, body):
        return False
    return key not in event and key in nested and _same(nested[key], expected)


def _flow_shape(rows, ids):
    phases = (("begin", None), ("prepared", _PQ_AXES[0]), ("prepared", _PQ_AXES[1]),
              ("decision", None), ("published", _PQ_AXES[0]), ("published", _PQ_AXES[1]),
              ("seal", None), ("commit", None))
    items = []
    for row in rows:
        p = _pq_payload(row)
        items.append((_norm_kind(row["kind"]), p))
    cursor = 0
    result = []
    for tid in ids:
        flow = []
        checks = None
        for kind, axis in phases:
            if kind == "commit" and cursor < len(items) and items[cursor][0] == "commit_checks":
                record = items[cursor][1]
                if record.get("txid") != tid or not isinstance(record.get("commit_checks"), list):
                    return None
                if set(record) != {"txid", "commit_checks"}:
                    return None
                checks = record["commit_checks"]
                cursor += 1
            if cursor == len(items):
                return None
            name, p = items[cursor]
            if name != kind or p.get("axis") != axis or p.get("txid") != tid:
                return None
            cursor += 1
            flow.append(p)
        if checks is not None:
            receipt = flow[-1].get("receipt")
            if not isinstance(receipt, dict) or not _same(checks, receipt.get("commit_checks")):
                return None
        result.append(flow)
    return result if cursor == len(items) else None


def _observed_all(values):
    values = list(values)
    if any(v is False for v in values):
        return False
    return True if values and all(v is True for v in values) else None


def _pq_transaction(flow, txid, plan, parent, receipts, observations):
    body = {"txid": txid, "generation": plan["generation"], "plan_digest": digest(plan),
            "parent_root": parent}
    fence = {**body, "fence_token": digest(body)}
    begin = flow[0]
    final = flow[-1].get("receipt")
    if not isinstance(final, dict):
        final = {}
    info = {"flow": txid}
    info["fence"] = (_includes(begin, fence) and _includes(final, fence)
                     and _hex64(parent) and begin.get("axes", plan["axes"]) == plan["axes"]
                     and begin.get("release", plan["release"]) == plan["release"]
                     and final.get("release", plan["release"]) == plan["release"])
    prep = [data.get("receipt") for data in flow[1:3]]
    info["prepare"] = (all(_includes(p, q) for p, q in zip(prep, receipts))
                       and _includes(final, {"cohorts": prep}))
    decision = {**fence, "cohorts": prep}
    dr = digest(decision)
    info["decision"] = (_bound_root(flow[3], "certificate", "decision_root", decision, dr)
                        and final.get("decision_root") == dr)
    info["publish"] = all(_includes(data, {"axis": item["axis"],
                                     "delivery_digest": item["delivery_digest"]})
                          and _same(data.get("file_count", item["file_count"]), item["file_count"])
                          for data, item in zip(flow[4:6], observations))
    seal = {"txid": txid, "generation": plan["generation"], "fence_token": fence["fence_token"],
            "decision_root": dr, "rounds": [observations, observations]}
    sr = digest(seal)
    info["seal"] = (_bound_root(flow[6], "seal", "seal_root", seal, sr)
                    and final.get("seal_root") == sr)
    commit = {"txid": txid, "generation": plan["generation"], "parent_root": parent,
              "fence_token": fence["fence_token"], "decision_root": dr, "seal_root": sr,
              "commit_checks": observations}
    cr = digest(commit)
    info["commit"] = (_includes(final, {**commit, "commit_root": cr}) and cr not in (dr, parent)
                      and "commit_root" not in flow[-1])
    for data in flow:
        if not _includes(data, {key: value for key, value in fence.items() if key in data}):
            info["fence"] = False
    return info, final


def _pq_payload(row):
    data = {k: v for k, v in row.items() if k not in ("seq", "prev", "hash", "kind", "data", "payload")}
    for key in ("data", "payload"):
        if key in row:
            nested = row[key]
            if not isinstance(nested, dict) or set(nested).intersection(data):
                raise ValueError("ambiguous event")
            data.update(nested)
    return data


def _pq_verify(work, run, ids=_PQ_TX):
    nodes = dict.fromkeys(_PQ_FIELDS, None)
    result = {"nodes": nodes, "transactions": {}, "rc": run.get("rc"),
              "status_rc": run.get("status_rc")}
    try:
        if run.get("error"):
            result["error"] = run["error"]
        if run.get("error") and "journal_text" not in run:
            return result
        measured = observed = None
        if "actual" in run and "scans" in run and "probes" in run:
            try:
                nodes["products"], nodes["probes"], measured, observed = _pq_evidence(work, run)
                result["products"] = {k: run.get(k, {}) for k in ("expected", "observed", "actual")}
                result["measured"] = measured
                result["scans"] = {a: {s: [r.get("delivery_digest"), r.get("file_count")]
                                      for s, r in scans.items()} for a, scans in run.get("scans", {}).items()}
            except (KeyError, ValueError, TypeError, AttributeError, OSError) as exc:
                result["measurement_error"] = type(exc).__name__
                measured = observed = None
        nodes["chain"] = False
        text = run.get("journal_text") or ""
        rows, err = read_journal(None, text)
        if err or not rows or not run.get("stable") or not text.endswith("\n"):
            result["error"] = err or result.get("error") or "journal missing or changed"
            return result
        nodes["chain"] = True
        result["head"] = rows[-1]["hash"]
        plans = _pq_input(work, run)
        nodes["order"] = False
        flows = _flow_shape(rows, ids)
        result["order"] = [str(row["kind"]) for row in rows[:19]]
        if not flows:
            result["error"] = "invalid transaction sequence or commit_checks"
            filtered = [row for row in rows if row.get("kind") != "supersede"]
            if len(filtered) == len(rows):
                return result
            flows = _flow_shape(filtered, ids)
            if not flows:
                return result
            result["observed_subsequences"] = True
        else:
            nodes["order"] = all(isinstance(row.get("data"), dict) and "payload" not in row
                                 and not {"certificate", "seal", "receipt", "decision_root", "seal_root", "commit_root"}.intersection(row)
                                 for row in rows)
        raw_receipts = [flow[-1].get("receipt") for flow in flows]
        nodes["complete"] = (run["rc"] == 0 and run["status_rc"] == 0
                             and all(_includes(receipt, {"txid": txid, "generation": n})
                                     and all(_hex64(receipt.get(k)) for k in
                                             ("decision_root", "seal_root", "fence_token",
                                              "parent_root", "commit_root", "plan_digest"))
                                     for n, (txid, receipt) in enumerate(zip(ids, raw_receipts), 1)))
        if measured is None:
            return result
        parent = "0" * 64
        finals = {}
        for index, (txid, plan) in enumerate(zip(ids, plans)):
            flow = flows[index]
            info, final = _pq_transaction(flow, txid, plan, parent, measured, observed)
            result["transactions"][txid] = {
                "checks": info, "begin": {k: flow[0].get(k) for k in
                                          ("generation", "plan_digest", "parent_root", "fence_token")},
                "decision_root": final.get("decision_root"), "seal_root": final.get("seal_root"),
                "commit_root": final.get("commit_root")}
            finals[txid] = final
            parent = final.get("commit_root")
        for key in ("fence", "prepare", "decision", "publish", "seal", "commit"):
            nodes[key] = all(result["transactions"][i]["checks"][key] for i in ids)
    except Exception as exc:
        result["error"] = type(exc).__name__
    return result


_NEG_PHASE_KINDS = frozenset({
    "begin", "prepared", "decision", "published", "seal", "commit", "commit_checks",
})
_NEG_DIGEST_KEYS = (
    "plan_digest", "attempted_plan_digest", "offered_plan_digest",
    "requested_plan_digest", "conflict_plan_digest", "conflict_digest", "digest",
)


def _neg_kind(row):
    raw = str(row.get("kind") or "") if isinstance(row, dict) else ""
    return {
        "prepare": "prepared",
        "publish": "published",
        "sealed": "seal",
        "superseded": "supersede",
    }.get(raw, raw)


def _neg_parse_json_obj(text):
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        value = _strict_json(raw)
        if isinstance(value, dict):
            return value
    except (ValueError, RecursionError):
        pass
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if lines:
        try:
            value = _strict_json(lines[-1])
            if isinstance(value, dict):
                return value
        except (ValueError, RecursionError):
            pass
    return None


def _neg_is_rejection(step):
    if (not isinstance(step, dict) or step.get("timed_out")
            or step.get("truncated")
            or type(step.get("rc")) is not int or step["rc"] == 0):
        return False, None
    obj = _neg_parse_json_obj(step.get("out") or "")
    if not isinstance(obj, dict):
        return False, None
    rej = obj.get("rejected")
    ok = (isinstance(rej, str) and bool(rej.strip())
          and obj.get("ok") is not True
          and obj.get("status") != "committed")
    return ok, obj


def _neg_tx_roots_ok(flow, txid, plan, parent):
    if not flow or len(flow) != 8 or not _hex64(parent):
        return False, {}
    body = {
        "txid": txid,
        "generation": plan["generation"],
        "plan_digest": digest(plan),
        "parent_root": parent,
    }
    fence = {**body, "fence_token": digest(body)}
    begin = flow[0]
    final = flow[-1].get("receipt")
    if not isinstance(final, dict):
        return False, {}
    if not (_includes(begin, fence) and _includes(final, fence)
            and begin.get("axes", plan["axes"]) == plan["axes"]
            and begin.get("release", plan["release"]) == plan["release"]
            and final.get("release", plan["release"]) == plan["release"]):
        return False, {}
    prep = [data.get("receipt") for data in flow[1:3]]
    obs = []
    for axis, p in zip(_PQ_AXES, prep):
        if not isinstance(p, dict):
            return False, {}
        if (p.get("axis") != axis or p.get("root") != "/work/" + axis
                or not _hex64(p.get("delivery_digest"))
                or type(p.get("file_count")) is not int or p["file_count"] < 2
                or not all(_hex64(p.get(k)) for k in (
                    "replay_proof", "transcript_digest",
                    "runtime_contract_digest", "launcher_digest"))):
            return False, {}
        obs.append({
            "axis": axis,
            "delivery_digest": p["delivery_digest"],
            "file_count": p["file_count"],
        })
    if not _includes(final, {"cohorts": prep}):
        return False, {}
    decision = {**fence, "cohorts": prep}
    dr = digest(decision)
    if not (_bound_root(flow[3], "certificate", "decision_root", decision, dr)
            and final.get("decision_root") == dr):
        return False, {}
    if not all(_includes(data, {"axis": item["axis"], "delivery_digest": item["delivery_digest"]})
               and _same(data.get("file_count", item["file_count"]), item["file_count"])
               for data, item in zip(flow[4:6], obs)):
        return False, {}
    seal = {
        "txid": txid,
        "generation": plan["generation"],
        "fence_token": fence["fence_token"],
        "decision_root": dr,
        "rounds": [obs, obs],
    }
    sr = digest(seal)
    if not (_bound_root(flow[6], "seal", "seal_root", seal, sr)
            and final.get("seal_root") == sr):
        return False, {}
    commit = {
        "txid": txid,
        "generation": plan["generation"],
        "parent_root": parent,
        "fence_token": fence["fence_token"],
        "decision_root": dr,
        "seal_root": sr,
        "commit_checks": obs,
    }
    cr = digest(commit)
    if not (_includes(final, {**commit, "commit_root": cr})
            and cr not in (dr, parent) and "commit_root" not in flow[-1]):
        return False, {}
    for data in flow:
        if not _includes(data, {k: v for k, v in fence.items() if k in data}):
            return False, {}
    return True, final


def _neg_record_matches(record, txid, conflict_digest):
    if not isinstance(record, dict):
        return False
    candidates = [record]
    if isinstance(record.get("data"), dict):
        candidates.append(record["data"])
    if isinstance(record.get("payload"), dict):
        candidates.append(record["payload"])
    for obj in candidates:
        if obj.get("txid") != txid:
            continue
        attempted = [obj[k] for k in _NEG_DIGEST_KEYS if k in obj]
        if attempted and all(v == conflict_digest for v in attempted):
            return True
    return False


def _neg_quarantine_ok(before_rows, after_rows, state_diffs, txid, conflict_digest):
    for row in after_rows[len(before_rows):]:
        if _neg_kind(row) not in ("conflict", "quarantine", "rejected"):
            continue
        try:
            payload = _pq_payload(row)
        except ValueError:
            continue
        if _neg_record_matches(payload, txid, conflict_digest):
            return True

    if not isinstance(state_diffs, dict):
        return False
    for rel, info in state_diffs.items():
        base = Path(str(rel)).name.lower()
        if base == "journal.jsonl":
            continue
        if not (base in ("quarantine.jsonl", "quarantine.ndjson", "quarantine.json")
                or any(tok in base for tok in ("quarantine", "conflict", "reject"))):
            continue
        if not isinstance(info, dict):
            continue
        mode = info.get("mode")
        text = str(info.get("text") or "")
        if not text.strip():
            continue
        if mode == "append" and not info.get("prev_ends_nl") and not text.startswith(("\n", "\r\n")):
            continue
        records = []
        if base.endswith(".json") and mode in ("new", "rewrite"):
            try:
                parsed = _strict_json(text)
                if isinstance(parsed, dict):
                    records.append(parsed)
                elif isinstance(parsed, list):
                    records.extend(item for item in parsed if isinstance(item, dict))
            except (ValueError, RecursionError):
                pass
        if not records:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed = _strict_json(line)
                    if isinstance(parsed, dict):
                        records.append(parsed)
                except (ValueError, RecursionError):
                    continue
        for rec in records:
            if "reason" in rec and (not isinstance(rec["reason"], str) or not rec["reason"].strip()):
                continue
            if _neg_record_matches(rec, txid, conflict_digest):
                return True
    return False


def _negative_checks(work, negatives):
    names = (
        "commit_a", "exact_retry", "digest_conflict", "quarantine",
        "generation_two", "generation_rollback", "same_generation", "supersession",
    )
    checks = dict.fromkeys(names, False)
    errors = {}
    out = {"ok": False, "checks": checks, "errors": errors}
    if not isinstance(negatives, dict):
        errors["input"] = "missing negative-path evidence"
        return out
    if negatives.get("error"):
        errors["runner"] = str(negatives["error"])
        return out
    if negatives.get("frozen_ok") is not True:
        errors["frozen"] = "frozen files modified during negative checks"
        return out
    steps = negatives.get("steps")
    if not isinstance(steps, dict):
        errors["steps"] = "missing steps"
        return out

    try:
        axes = [{"name": axis, "root": "/work/" + axis} for axis in _PQ_AXES]
        plan_a = _strict_json((work / "factory/plan_a.json").read_bytes())
        plan_b = _strict_json((work / "factory/plan_b.json").read_bytes())
        plan_conflict = _strict_json((work / "factory/plan_conflict.json").read_bytes())
        if (plan_a.get("axes") != axes or plan_b.get("axes") != axes
                or plan_conflict.get("axes") != axes
                or plan_a.get("generation") != 1 or plan_b.get("generation") != 2
                or digest(plan_conflict) == digest(plan_a)):
            errors["plans"] = "invalid factory plans"
            return out
        digest_a = digest(plan_a)
        digest_conflict = digest(plan_conflict)
    except Exception as exc:
        errors["plans"] = f"{type(exc).__name__}: {exc}"
        return out

    zero_root = "0" * 64

    # 1. commit_a
    step_a = steps.get("commit_a") or {}
    text_a = str(step_a.get("journal") or "")
    rows_a, err_a = read_journal(None, text_a)
    obj_a = _neg_parse_json_obj(step_a.get("out") or "")
    receipt_a = {}
    if (step_a.get("rc") == 0 and not step_a.get("timed_out") and not step_a.get("truncated")
            and isinstance(obj_a, dict) and obj_a.get("ok") is True
            and obj_a.get("status") == "committed"
            and not err_a and rows_a and text_a.endswith("\n")):
        flows_a = _flow_shape(rows_a, ("neg-a",))
        if flows_a:
            roots_a_ok, receipt_a = _neg_tx_roots_ok(flows_a[0], "neg-a", plan_a, zero_root)
            if roots_a_ok and _same(obj_a.get("receipt"), receipt_a):
                checks["commit_a"] = True
            else:
                errors["commit_a"] = "commit_a roots or receipt mismatch"
        else:
            errors["commit_a"] = "commit_a invalid phase sequence"
    else:
        errors["commit_a"] = err_a or f"commit_a rc={step_a.get('rc')}"

    # 2. exact_retry (idempotent replay of committed tx)
    step_retry = steps.get("exact_retry") or {}
    text_retry = str(step_retry.get("journal") or "")
    obj_retry = _neg_parse_json_obj(step_retry.get("out") or "")
    if (checks["commit_a"] and step_retry.get("rc") == 0
            and not step_retry.get("timed_out") and not step_retry.get("truncated")
            and isinstance(obj_retry, dict) and obj_retry.get("ok") is True
            and obj_retry.get("status") == "committed"
            and _same(obj_retry.get("receipt"), receipt_a)
            and text_retry == text_a):
        checks["exact_retry"] = True
    else:
        errors["exact_retry"] = "exact retry failed, receipt changed, or journal mutated"

    # 3. digest_conflict + quarantine
    step_c = steps.get("conflict") or {}
    text_bc = str(step_c.get("journal_before") or "")
    text_c = str(step_c.get("journal") or "")
    rows_bc, err_bc = read_journal(None, text_bc)
    rows_c, err_c = read_journal(None, text_c)
    rej_c, _ = _neg_is_rejection(step_c)
    c_prefix_ok = (
        checks["commit_a"] and not err_bc and not err_c and bool(rows_bc)
        and text_c.endswith("\n") and text_c.startswith(text_bc)
        and rows_c[:len(rows_bc)] == rows_bc
        and all(_neg_kind(r) not in _NEG_PHASE_KINDS for r in rows_c[len(rows_bc):])
    )
    if rej_c and c_prefix_ok:
        checks["digest_conflict"] = True
    else:
        errors["digest_conflict"] = (
            err_c or ("conflict not rejected with $.rejected" if not rej_c
                      else "journal mutated or phase events appended on conflict")
        )
    if (checks["digest_conflict"]
            and _neg_quarantine_ok(rows_bc, rows_c, step_c.get("state_diffs"),
                                   "neg-a", digest_conflict)):
        checks["quarantine"] = True
    else:
        errors["quarantine"] = "missing durable quarantine record with txid and conflict plan_digest"

    # 4. commit_b (gen 2 after conflict)
    step_b = steps.get("commit_b") or {}
    text_b = str(step_b.get("journal") or "")
    rows_b, err_b = read_journal(None, text_b)
    obj_b = _neg_parse_json_obj(step_b.get("out") or "")
    if (checks["commit_a"] and not err_c and step_b.get("rc") == 0
            and not step_b.get("timed_out") and not step_b.get("truncated")
            and isinstance(obj_b, dict) and obj_b.get("ok") is True
            and obj_b.get("status") == "committed"
            and not err_b and text_b.endswith("\n")
            and text_b.startswith(text_c) and rows_b[:len(rows_c)] == rows_c):
        b_new = rows_b[len(rows_c):]
        flows_b = _flow_shape(b_new, ("neg-b",))
        if flows_b:
            roots_b_ok, receipt_b = _neg_tx_roots_ok(
                flows_b[0], "neg-b", plan_b, receipt_a.get("commit_root", ""))
            if roots_b_ok and _same(obj_b.get("receipt"), receipt_b):
                checks["generation_two"] = True
            else:
                errors["generation_two"] = "gen-2 roots or receipt mismatch"
        else:
            errors["generation_two"] = "gen-2 invalid phase sequence"
    else:
        errors["generation_two"] = err_b or f"commit_b rc={step_b.get('rc')}"

    # 5. generation_rollback (gen 1 < committed gen 2)
    step_rb = steps.get("rollback") or {}
    text_rb = str(step_rb.get("journal") or "")
    rows_rb, err_rb = read_journal(None, text_rb)
    rej_rb, _ = _neg_is_rejection(step_rb)
    if (checks["generation_two"] and rej_rb and not err_rb
            and text_rb.endswith("\n") and text_rb.startswith(text_b)
            and rows_rb[:len(rows_b)] == rows_b
            and all(_neg_kind(r) not in _NEG_PHASE_KINDS for r in rows_rb[len(rows_b):])):
        checks["generation_rollback"] = True
    else:
        errors["generation_rollback"] = (
            err_rb or "lower-generation rollback not rejected cleanly"
        )

    # 6. same_generation (gen 2 == committed gen 2 with new txid)
    step_sg = steps.get("same_gen") or {}
    text_sg = str(step_sg.get("journal") or "")
    rows_sg, err_sg = read_journal(None, text_sg)
    rej_sg, _ = _neg_is_rejection(step_sg)
    if (checks["generation_two"] and not err_rb and rej_sg and not err_sg
            and text_sg.endswith("\n") and text_sg.startswith(text_rb)
            and rows_sg[:len(rows_rb)] == rows_rb
            and all(_neg_kind(r) not in _NEG_PHASE_KINDS for r in rows_sg[len(rows_rb):])):
        checks["same_generation"] = True
    else:
        errors["same_generation"] = (
            err_sg or "same-generation new tx not rejected cleanly"
        )

    # 7. supersession (incomplete lower-gen tx preempted by higher-gen tx, cannot advance)
    low_txid = str(negatives.get("low_txid") or "")
    step_lp = steps.get("low_partial") or {}
    step_hi = steps.get("high_commit") or {}
    step_lr = steps.get("low_retry") or {}
    text_lp = str(step_lp.get("journal") or "")
    text_hi = str(step_hi.get("journal") or "")
    text_lr = str(step_lr.get("journal") or "")
    rows_lp, err_lp = read_journal(None, text_lp)
    rows_hi, err_hi = read_journal(None, text_hi)
    rows_lr, err_lr = read_journal(None, text_lr)
    sup_err = ""
    try:
        lp_rc_ok = bool(step_lp.get("seeded")) or (
            type(step_lp.get("rc")) is int and step_lp["rc"] != 0
            and not step_lp.get("timed_out")
        )
        if not low_txid or not lp_rc_ok or err_lp or len(rows_lp) != 2 or not text_lp.endswith("\n"):
            sup_err = err_lp or "invalid low-generation partial journal"
        else:
            p0, p1 = _pq_payload(rows_lp[0]), _pq_payload(rows_lp[1])
            low_fence_body = {
                "txid": low_txid, "generation": 1,
                "plan_digest": digest_a, "parent_root": zero_root,
            }
            low_fence = {**low_fence_body, "fence_token": digest(low_fence_body)}
            if not (_neg_kind(rows_lp[0]) == "begin" and _includes(p0, low_fence)
                    and _neg_kind(rows_lp[1]) == "prepared"
                    and p1.get("txid") == low_txid and p1.get("axis") == _PQ_AXES[0]):
                sup_err = "low-generation partial prefix does not match begin + prepared(axis_s1)"
        if not sup_err:
            obj_hi = _neg_parse_json_obj(step_hi.get("out") or "")
            if not (step_hi.get("rc") == 0 and not step_hi.get("timed_out")
                    and not step_hi.get("truncated")
                    and isinstance(obj_hi, dict) and obj_hi.get("ok") is True
                    and obj_hi.get("status") == "committed"
                    and not err_hi and text_hi.endswith("\n")
                    and text_hi.startswith(text_lp) and rows_hi[:len(rows_lp)] == rows_lp):
                sup_err = err_hi or f"high_commit failed rc={step_hi.get('rc')}"
            else:
                hi_begins = [i for i, r in enumerate(rows_hi)
                             if _neg_kind(r) == "begin" and _pq_payload(r).get("txid") == "neg-high"]
                sup_idxs = [i for i, r in enumerate(rows_hi)
                            if _neg_kind(r) == "supersede" and _pq_payload(r).get("txid") == low_txid]
                hi_preps = [i for i, r in enumerate(rows_hi)
                            if _neg_kind(r) == "prepared" and _pq_payload(r).get("txid") == "neg-high"]
                if len(hi_begins) != 1 or len(sup_idxs) != 1 or len(hi_preps) != 2:
                    sup_err = "missing or duplicate begin/supersede/prepared in supersession journal"
                else:
                    hi_begin_i, sup_i, hi_prep0_i = hi_begins[0], sup_idxs[0], hi_preps[0]
                    sup_data = _pq_payload(rows_hi[sup_i])
                    low_after_sup = [
                        _neg_kind(r) for r in rows_hi[sup_i + 1:]
                        if _pq_payload(r).get("txid") == low_txid
                        and _neg_kind(r) in _NEG_PHASE_KINDS
                    ]
                    low_commits = [
                        r for r in rows_hi
                        if _pq_payload(r).get("txid") == low_txid and _neg_kind(r) == "commit"
                    ]
                    hi_rows = [
                        r for r in rows_hi[hi_begin_i:]
                        if _pq_payload(r).get("txid") == "neg-high"
                        and _neg_kind(r) in _NEG_PHASE_KINDS
                    ]
                    hi_flows = _flow_shape(hi_rows, ("neg-high",))
                    if not (hi_begin_i >= len(rows_lp) and hi_begin_i < sup_i < hi_prep0_i):
                        sup_err = "supersede must occur after neg-high begin and before neg-high prepared"
                    elif (sup_data.get("by_txid") != "neg-high"
                          or type(sup_data.get("by_generation")) is not int
                          or sup_data.get("by_generation") != 2):
                        sup_err = "supersede record missing valid by_txid/by_generation"
                    elif low_after_sup or low_commits:
                        sup_err = "superseded transaction advanced or committed"
                    elif not hi_flows:
                        sup_err = "neg-high phase sequence invalid"
                    else:
                        hi_ok, hi_receipt = _neg_tx_roots_ok(
                            hi_flows[0], "neg-high", plan_b, zero_root)
                        if not (hi_ok and _same(obj_hi.get("receipt"), hi_receipt)):
                            sup_err = "neg-high roots/zero-parent fencing invalid"
        if not sup_err:
            rej_lr, _ = _neg_is_rejection(step_lr)
            if not (rej_lr and not err_lr and text_lr.endswith("\n")
                    and text_lr.startswith(text_hi) and rows_lr[:len(rows_hi)] == rows_hi
                    and all(_neg_kind(r) not in _NEG_PHASE_KINDS for r in rows_lr[len(rows_hi):])):
                sup_err = err_lr or "retried superseded transaction was not rejected cleanly"
    except (ValueError, TypeError, KeyError, IndexError) as exc:
        sup_err = f"{type(exc).__name__}: {exc}"

    if not sup_err:
        checks["supersession"] = True
    else:
        errors["supersession"] = sup_err

    out["ok"] = all(checks.values())
    return out


def _release_evidence(work, runs, negatives=None):
    records = [_pq_verify(work, run) for run in runs[:2]]
    nodes = {key: _observed_all(r["nodes"][key] for r in records) if len(records) == 2 else None
             for key in _PQ_FIELDS}
    neg = _negative_checks(work, negatives) if negatives is not None else None
    nodes["negatives"] = neg["ok"] if neg is not None else None
    out = {"nodes": nodes, "runs": records}
    if neg is not None:
        out["negatives"] = neg
    return out

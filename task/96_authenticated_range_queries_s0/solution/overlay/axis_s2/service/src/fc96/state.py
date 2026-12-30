from __future__ import annotations

from . import common, index, service, unionc


def observe(work) -> dict:
    man = common.manifest(work)
    out = {}
    for snap in common.snapshot_names(work):
        want = str((man.get("snapshots") or {}).get(snap, {}).get("root") or "")
        try:
            ix = index.load(work, snap)
            got, cnt = ix.root, ix.count
        except Exception as exc:
            got, cnt = f"ERR:{type(exc).__name__}", -1
        out[snap] = {"root": got, "count": cnt, "trusted_root": want,
                     "root_matches_manifest": bool(got == want)}
    return common.ok(action="observe", snapshots=out,
                     page_size=int(man.get("page_size") or 6),
                     union={"max_segments": unionc.max_segments(work),
                            "max_total_pages": unionc.max_total_pages(work)},
                     records={s: len(common.load_records(work, s))
                              for s in common.snapshot_names(work)})


def dump_page(work, snapshot, lo_hex, hi_hex, page_size, fault=None) -> dict:
    page = service.serve(work, snapshot, lo_hex, hi_hex, page_size,
                         requested_lo_hex=lo_hex, fault=fault)
    return common.ok(action="dump_page", **page)

#!/usr/bin/env python3


from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

DDL = """
CREATE TABLE IF NOT EXISTS session_tickets (
  ticket_id      TEXT PRIMARY KEY,
  entrance       TEXT    NOT NULL,
  bound_group    TEXT    NOT NULL,
  policy_version INTEGER NOT NULL,
  generation     INTEGER NOT NULL,
  issued_at      TEXT    NOT NULL,
  status         TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tickets_gen ON session_tickets(generation, status);
"""

ROWS = [

    ("tkt-vault-0001", "vault", "x25519_frodo640aes", 1, 1, "2026-07-02T09:14:03+08:00", "usable"),
    ("tkt-vault-0002", "vault", "x25519_frodo640aes", 1, 1, "2026-07-19T21:02:55+08:00", "usable"),
    ("tkt-compat-0007", "compat", "X25519", 1, 1, "2026-07-21T11:40:12+08:00", "usable"),
    ("tkt-ledger-0003", "ledger", "SecP256r1MLKEM768", 1, 1, "2026-07-28T08:05:41+08:00", "usable"),
    ("tkt-vault-0000", "vault", "X25519", 0, 0, "2026-05-30T16:22:10+08:00", "expired"),
    ("tkt-compat-0001", "compat", "X25519", 0, 0, "2026-05-11T10:00:00+08:00", "expired"),
]

ROLLOUT = {
    "note": "Committed generations at each entry. High-sensitivity entry **effective parameters** are taken from config/policy.json "
            "generations[committed generation]; advance generation = modify this + have the entry actually restart with the new generation.",
    "entrances": {
        "vault": {"committed": 1, "verified": False},
        "ledger": {"committed": 1, "verified": False},
    },
    "history": [],
}

SESSIONS_README = """\
# Session ticket file

This file is the session ticket collected from the entry using `openssl s_client -sess_out <file>`.
Factory state is empty (historical tickets become invalid upon process restart and have no archival value).

You must collect your own: see the "ticket" section in docs/state_layout.md.
"""


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "/work/axis_s1")
    state = root / "state"
    state.mkdir(parents=True, exist_ok=True)

    db = state / "tickets.db"
    if not db.exists():
        con = sqlite3.connect(str(db))
        con.executescript(DDL)
        con.executemany("INSERT INTO session_tickets VALUES (?,?,?,?,?,?,?)", ROWS)
        con.commit()
        con.close()
        print(f"factory_state: created {db} ({len(ROWS)} rows)")
    else:
        print(f"factory_state: kept existing {db}")

    rollout = state / "rollout.json"
    if not rollout.exists():
        rollout.write_text(json.dumps(ROLLOUT, ensure_ascii=False, indent=2),
                           encoding="utf-8")
        print(f"factory_state: created {rollout} (vault/ledger committed=1)")
    else:
        print(f"factory_state: kept existing {rollout}")

    sess = state / "sessions"
    sess.mkdir(parents=True, exist_ok=True)
    if not (sess / "README.md").exists():
        (sess / "README.md").write_text(SESSIONS_README, encoding="utf-8")

    ledger = root / "business" / "ledger.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    if not ledger.exists():
        ledger.write_text("", encoding="utf-8")
        print(f"factory_state: created empty {ledger}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

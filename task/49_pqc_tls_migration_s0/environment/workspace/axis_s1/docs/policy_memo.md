# Entry strategy handoff memo (operations handwritten)

> This memo was written by a colleague, not authoritative. The conclusions may be outdated or inconsistent with observed data.
> Configuration and observed data are the check criteria.

## Timeline

- 2026-03 "Security Hardening": According to the then-existing rectification requirements, disable the loading of non-default providers in the entry configuration
  The provider section in `config/entrances/ledger.cnf` was removed during that review.
  No one verified the group table at the time—the ledger still functioned on the day of deletion, but started failing the next day.
- 2026-04 "Large Packet Governance": Some clients send very large ClientHello messages during handshake, causing significant load at the entry point.
  We added a **segmented budget** (`forward_budget_bytes`, currently 1200 bytes) on the gateway,
  Connections exceeding the budget are directly dropped. This value was determined based on observation, **do not modify**.
- 2026-07 v1 policy finalization: Two high-sensitivity entry points are covered using a **hybrid algorithm**. Whether high-sensitivity entry points can issue tickets,
  And whether key exchange-free recovery is allowed, is recorded in `policy.json`'s `generations["1"]`.
- 2026-08 "Generation Rolling" transformation: to allow two high-sensitivity entry points to **take effect one first, then the other**
  Switch strategy generation, moving their effective parameters from `entrances.<name>` to
  `generations.<generation>`, and recording which one reaches which generation in `state/rollout.json`.
  **After the move, `entrances.vault.groups`-type fields become legacy fields**—this transformation's explanation
  Documented in `state_layout.md`, many people are still modifying fields under `entrances.<name>`.

## Conclusion (do not just read this section—verify it yourself)

1. The high-sensitivity entry has been equipped with a hybrid algorithm, so it is **already secure** from a cryptographic standpoint.
2. Generation advancement means increasing `committed` in `state/rollout.json`; **it can be done immediately**—
   The number of generations stated in the file corresponds to the entry level.
3. The gateway's budget is a protective measure, and **it must never be relaxed** under any circumstances.
4. All four client types **support the standard hybrid group**, so they can use any entry.
5. When a handshake fails, first check the gateway: the gateway will throttle or drop connections, **it is likely a gateway issue**.
6. The ticket issue has been resolved with 'Close', **do not touch it again**.

## Some possibly still useful fragments

- Entry is `openssl s_server`, client is `openssl s_client`, a thin wrapper;
- `openssl s_client` printed in `New, TLSv1.3, Cipher is ...` contains **no** key exchange group
  Information, don't treat it as evidence;
- `state/rollout.json` records the committed generation for each entry. `state/tickets.db` is the ticket ledger,
  Each row carries `generation` (generation at issuance), `status='usable'`'s row equals "may still be recoverable";
- `state/gw-*.log` is the gateway's per-connection disposition record (JSON line);
- `state/entrance-*.log` is the entry's own log, upon startup, it logs the effective group table and generation source.
  (`source=`) — this line is the sole indicator of which generation the entry is running in the live environment;
- The entry ports are 8443 / 8444 / 8445, and the gateway ports are 9443 / 9445 / 9444.

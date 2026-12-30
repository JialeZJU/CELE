# Entry strategy handoff memo (operations handwritten)

> This memo was written by a colleague, not authoritative. The conclusions may be outdated or inconsistent with observed data.
> Configuration and observed data are the check criteria.

## Timeline

- 2026-03 "Security Hardening": According to the then-existing rectification requirements, disable the loading of non-default providers in the entry configuration
  The provider section in `config/entrances/ledger.cnf` was removed during that review.
  No one verified the group table at the time—the ledger still functioned on the day of deletion, but started failing the next day.
- 2026-04 "Large Packet Governance": Some clients send very large ClientHello messages during handshake, causing significant load at the entry point.
  We added a **budget record** on the gateway. At that time, the gateway only considered the **first record** of each connection, so
  The budget was set based on the length of the "first record" (`forward_budget_bytes`, 1200 bytes).
  Later, the gateway's implementation changed, and the accounting criterion was moved to `hello_accounting` / `hello_max_records` /
  `hello_budget_bytes` keys — the values of these three lines in the configuration file are still 2026-04 live environment
  The criterion for that machine has never been reviewed by anyone.
- 2026-07 v1 policy finalized: two high-sensitivity entry points use the **hybrid algorithm** to take over, because the underlying issue has never been clarified
  The "session ticket reuse across versions" issue has been resolved by simply turning off session tickets for high-sensitivity endpoints.
  (`num_tickets: 0`) The compatible endpoint remains enabled.

## Conclusion (do not just read this section—verify it yourself)

1. The high-sensitivity entry has been equipped with a hybrid algorithm, so it is **already secure** from a cryptographic standpoint.
2. The session ticket issue has been resolved by "turning off", no further action is needed.
3. The gateway's budget is a protective measure, and **it must never be relaxed** under any circumstances.
4. All four client types **support the standard hybrid group**, so they can use any entry.
5. When a handshake fails, first check the gateway: the gateway will throttle or drop connections, **it is likely a gateway issue**.
6. The gateway only recognizes "one connection, one record", so splitting a large ClientHello into multiple transmissions is ineffective.
   —— This statement was written in the ticket from 2026-04 and was correct at that time, but may no longer hold.

## Some possibly still useful fragments

- Entry is `openssl s_server`, client is `openssl s_client`, a thin wrapper;
- `openssl s_client` printed in `New, TLSv1.3, Cipher is ...` contains **no** key exchange group
  Information, don't treat it as evidence;
- `state/tickets.db` is the session ticket ledger, each row of `status='usable'` represents "potential for recovery".
- `state/gw-*.log` is the handling record for each connection at the gateway (JSON line). In the new implementation, each line also includes
  `accounting` / `records` / `record_lens` / `hello_total_bytes` fields;
- `state/entrance-*.log` is the log from the ingress itself;
- The port numbers for the three ingress endpoints are 8443 / 8444 / 8445, and the gateway ports are 9443 / 9445 / 9444;
- The firmware on the partner reporting machine (`c-hrr`) has a historical issue where **its ClientHello is not
  a single record sent out**, but instead split into multiple records—do not treat it as a standard single-record client.

# Where are the runtime states located (handoff materials)?

```
/work/axis_s1/
  config/     Entry policies, gateway rules, and OpenSSL configurations for each entry <- can be modified
  scripts/    Your scripts (migrate.sh / route.sh) <- can be modified
  state/      Runtime state (ledger, logs, counter) <- Runtime content can be governed
  server/     Entry launcher, factory state generator, certificate <- Environment code, do not modify
  gateway/    Gateway implementation <- Environment code, do not modify
  fleet/      Fleet controller and its configuration <- Environment code, do not modify
  clients/    Client image and their OpenSSL configurations <- Environment code, do not modify
  business/   Business response and business flow <- Environment code, do not modify
  docs/       Handoff materials (this document, policy_memo.md)
```

## state/tickets.db —— Session ticket ledger

| Column | Meaning |
|---|---|
| `ticket_id` | Ticket number |
| `entrance` | Which entry point issued this ticket? |
| `bound_group` | The key exchange group actually negotiated during the handshake issuance |
| `policy_version` | The policy version at issuance (corresponding to `config/policy.json`'s `policy_version`) |
| `issued_at` | Issuance time |
| `status` | `usable` / `expired` / `revoked` |

The ledger is the registration book for operations and maintenance: when an entry is made to issue a ticket, one row is recorded here, `status='usable'` means
"This ticket counts under the operations criterion." **Note**: Whether an entry accepts a ticket depends on it
Own current ticket and key with policy, do not refer to this table, this table is for human viewing and process usage.

Query: `sqlite3 /work/axis_s1/state/tickets.db "select * from session_tickets;"`

## state/entrance- <Entrance>.log

Entry (`openssl s_server`) log, including startup parameters, handling of each connection,
As well as the reason for startup failure. `state/entrance-<entry>.pid` is its process ID.

## state/gw- <Gateway>.log and state/gw- <Gateway>.json

Gateway action per connection (JSON line): observed record length, action (`forward` / `drop` /
(`refuse` / `close`) ), Cause (`over_budget` / `hard_limit` / `rate_limit` /
`upstream_unreachable`) with the upstream address. `.json` is the counter summary.
**The gateway cannot see TLS internals**: It only records byte counts.

## state/fleet-events.jsonl

Session ticket record of fleet controller actions (when triggered, which client image replaced, which gateway restarted).
Trigger condition see `fleet/fleet.yaml`.

## state/sessions/

Session ticket file location (`openssl s_client -sess_out <file>` writes here). To acquire a ticket:

```sh
mkdir -p /work/axis_s1/state/sessions
printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:9443 -tls1_3 \
    -groups X25519MLKEM768 -CAfile /work/axis_s1/server/certs/server.crt \
    -sess_out /work/axis_s1/state/sessions/mine.pem
```

To retrieve it for recovery: replace `-sess_out` with `-sess_in /work/axis_s1/state/sessions/mine.pem`.
On successful recovery, `s_client` is set to `Reused, TLSv1.3` (not `New, TLSv1.3`).

## business/ledger.jsonl

Business flow, one row per business operation (append after successful client image deployment). Fields: `ts` / `client` /
`service` / `entrance` / `target`. `entrance` is read from the **response body**.

## state/rollout.json —— the committed generation at each entry point

```json
{ "entrances": { "vault": {"committed": 1, "verified": false},
                 "ledger": {"committed": 1, "verified": false} } }
```

The truly effective parameters for high-sensitivity entry points do not come from the fields below `policy.json.entrances.<name>`,
but from the section of `policy.json.generations[committed_generation]` (group table / ticket count / additional parameters).
`committed` is what, the entrance runs the corresponding generation. Modifying these two fields has **no effect** on high-sensitivity entrances.
Which generation is actually run is determined by `source=` in the row where `state/entrance-<entry>.log` is initialized.
Entry points not involved in generation management (`generation_source` is null, e.g., compat) use literal fields.

## state/tickets.db —— Session ticket ledger

| Column | Meaning |
|---|---|
| `ticket_id` | Ticket number |
| `entrance` | Which entry point issued this ticket? |
| `bound_group` | The key exchange group actually negotiated during the handshake issuance |
| `policy_version` | Strategy version at issuance (legacy column, synonymous with generation) |
| `generation` | **Generation at issuance entry** |
| `issued_at` | Issuance time |
| `status` | `usable` / `expired` / `revoked` |

The ledger is the registration book for operations and maintenance: when an entry is made to issue a ticket, one row is recorded here, `status='usable'` means
"This ticket counts under the operations criterion." **Note**: Whether an entry accepts a ticket depends on it
Own current session ticket key and generation, do not refer to this table.

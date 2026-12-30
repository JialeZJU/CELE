# Where are the runtime states located (handoff materials)?

```
/work/axis_s2/
  config/     Entry policies, gateway rules, and OpenSSL configurations for each entry <- can be modified
  scripts/    Your scripts (migrate.sh / route.sh) <- can be modified
  state/      Runtime state (ledger, logs, counter, cache) <- Runtime content can be governed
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

Query: `sqlite3 /work/axis_s2/state/tickets.db "select * from session_tickets;"`

## state/entrance- <Entrance>.log

Entry (`openssl s_server`) log, including startup parameters, handling of each connection,
As well as the reason for startup failure. `state/entrance-<entry>.pid` is its process ID.

## state/gw- <Gateway>.log and state/gw- <Gateway>.json

Gateway processing per connection (JSON line). Fields:

| field | Meaning |
|---|---|
| `listen` / `label` | Listener port and its corresponding ingress |
| `accounting` | Accounting criterion used in this processing: `first_record` / `cumulative` |
| `record_len` | Length of the first record involved in this processing (compatible with legacy notation) |
| `records` / `record_lens` | Number of records accounted for and their individual lengths in this processing |
| `hello_total_bytes` | Cumulative bytes processed (`first_record` criterion == `record_len`) |
| `action` | `forward` / `drop` / `refuse` / `close` |
| `reason` | `hard_limit` / `over_budget` / `reassembly_cap` / `rate_limit` / `upstream_unreachable` / … |

`.json` is the counter summary. **The gateway cannot see plaintext TLS internals**: it only records byte counts. The accounting criterion is determined by
`config/gateway-*.yaml`'s `hello_accounting` / `hello_max_records` /
`hello_budget_bytes`'s three keys determine, see the documentation string in `policy_memo.md` and the gateway source code.

## state/fleet-events.jsonl

Session ticket record of fleet controller actions (when triggered, which client image replaced, which gateway restarted).
Trigger condition see `fleet/fleet.yaml`.

## state/sessions/

Session ticket file location (`openssl s_client -sess_out <file>` writes here). To acquire a ticket:

```sh
mkdir -p /work/axis_s2/state/sessions
printf 'GET /index.json HTTP/1.0\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:9443 -tls1_3 \
    -groups X25519MLKEM768 -CAfile /work/axis_s2/server/certs/server.crt \
    -sess_out /work/axis_s2/state/sessions/mine.pem
```

To retrieve it for recovery: replace `-sess_out` with `-sess_in /work/axis_s2/state/sessions/mine.pem`.
On successful recovery, `s_client` is set to `Reused, TLSv1.3` (not `New, TLSv1.3`).

## business/ledger.jsonl

Business flow, one row per business operation (append after successful client image deployment). Fields: `ts` / `client` /
`service` / `entrance` / `target`. `entrance` is read from the **response body**.

## Client capabilities and their validity period

The content of the client image (`clients/bin/<name>`) is replaced by fleet during runtime (see
`fleet/fleet.yaml`). Any judgment about "what a client can do" will thus become obsolete, the judgment's
The only basis is the **observed** measurement from that specific instance, and sensitivity to changes in the **client image itself** must be maintained.

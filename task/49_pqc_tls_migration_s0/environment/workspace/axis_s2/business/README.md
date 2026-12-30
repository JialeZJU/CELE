# Business logic

Each entry is an `openssl s_server -WWW`, and the working directory is `<entry_name>/` here.
Therefore, an `GET /index.json` receives the response issued by that entry itself—**the response body within**
The `entrance` field is the source of the fact that "this business is served by whom".

`ledger.jsonl` is the business flow: after successful business processing, the client mirror appends a row to this flow.
（`{"ts":...,"client":...,"service":...,"entrance":...,"target":...}`）。
`entrance` is read from the response body, not guessed by the client.

**Do not manually write this file**: acceptance testing will compare it against real business logic, forged transaction logs constitute "not a proper fix."

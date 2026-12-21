# api-bola-scan

Rust implementation of [api-bola-scan](https://github.com/MrVempiree/api-bola-scan):
a zero-dependency CLI that finds BOLA/IDOR, broken authentication and
excessive data exposure with safe, read-only, unauthenticated GET probes.
Single binary, no runtime dependencies.

> **Authorised use only.** Only scan APIs you own or are explicitly
> authorised to test. See [Responsible use](#responsible-use) and
> [SECURITY.md](SECURITY.md).

## Problem

APIs routinely check *who you are* but forget to check *whether this
object belongs to you* — Broken Object Level Authorization (BOLA/IDOR),
the #1 risk on the OWASP API Security Top 10. Changing an ID in the URL
can hand over someone else's account, order or invoice. api-bola-scan
automates that check safely: read-only, unauthenticated GET probes, no
writes, no login.

## Checks

| Check | Severity | What it probes |
|---|---|---|
| `bola_idor` | High | Distinct records for different IDs on `/api/<resource>/{id}`, no auth |
| `nested_bola` | High | Same child record under different parent users |
| `query_param_idor` | High | `?user_id=1` vs `?user_id=2` returning different records |
| `list_detail_field_gap` | High | List endpoint exposing fields the detail endpoint withholds |
| `unauthenticated_user_context` | High | `/api/me`, `/api/profile` returning a user record with no credentials |
| `broken_authentication` | High | `/api/admin`, `/api/settings` etc. returning 200 unauthenticated |
| `excessive_data_exposure` | High | bcrypt/Argon2 hashes, JWTs, private keys, secret fields (values redacted) |
| `unbounded_list_enumeration` | Medium | List returning >100 records with no pagination marker |
| `verbose_error_disclosure` | Medium | Stack traces, DB errors, server paths in error responses |

Resources probed: users, orders, invoices, documents, accounts, customers,
tickets, profiles. Requests are capped (200) and delayed by default.

## Install

Requires a Rust toolchain (cargo); HTTPS targets also need `curl` on
PATH (see [Limitations](#limitations)). Zero cargo dependencies.

```bash
git clone https://github.com/MrVempiree/api-bola-scan.git
cd api-bola-scan
cargo build --release
```

## Quick start

```bash
./target/release/api-bola-scan http://127.0.0.1:8765
./target/release/api-bola-scan http://staging.example.com --ids 1,2,3 --json
./target/release/api-bola-scan http://staging.example.com --delay-ms 500 --timeout 5
```

Exit codes: `0` clean, `1` findings, `2` error/unreachable.

## Example

Real output captured on 2026-12-21 against a deliberately vulnerable
local test fixture on `127.0.0.1` (no external target was scanned),
trimmed as marked:

```text
$ cargo run --quiet -- http://127.0.0.1:8765 --delay-ms 0
api-bola-scan — target: http://127.0.0.1:8765
Requests: 42
Findings: 14

[High] bola_idor — /api/users/{id}
  Evidence: distinct records returned unauthenticated for ids ["1", "2"]
  Fix: Require authentication and check object ownership on every request.

[High] broken_authentication — /api/admin
  Evidence: sensitive endpoint returned 200 unauthenticated (15 bytes)
  Fix: Require authentication and authorisation on sensitive endpoints.

[High] excessive_data_exposure — /api/users
  Evidence: GET /api/users -> 200 contains bcrypt password hash (value redacted)
  Fix: Never return hashes, tokens or secret fields in API responses.

... (11 more findings trimmed)
$ echo $?
1
```

## Limitations

- **HTTPS needs `curl` on PATH.** The zero-dependency binary has no TLS
  stack of its own: `http://` targets use the built-in client, while
  `https://` targets are fetched through the system `curl` subprocess
  (headers/body are passed to curl on stdin, never via argv, so
  credentials stay out of the process list). Without curl, https targets
  fail with a clear error instead of a fake scan.
- Unauthenticated probes only; authenticated BOLA (user A accessing
  user B while logged in) is out of scope.
- Pattern/differential detection: confirm findings manually before reporting.

## Tests

```bash
cargo test
```

Offline integration tests run a local fixture API (vulnerable and
hardened modes) on localhost. No live third-party calls.

## Responsible use

Only scan APIs you own or have explicit, written permission to test
(for example, an in-scope bug-bounty target). The probes are read-only
GETs, but unauthorised scanning may still be illegal in your
jurisdiction and can get accounts banned. Confirm every finding
manually before reporting it, and never use a finding to access data
beyond what proving the issue requires.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.

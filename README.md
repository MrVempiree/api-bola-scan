# api-bola-scan

[![CI](https://github.com/MrVempiree/api-bola-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/api-bola-scan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**API security tester — finds BOLA/IDOR, broken auth and excessive data exposure with safe unauthenticated probes.**

## What is this?

`api-bola-scan` is a small CLI (Python 3.11+, standard library only) that you point at a live API. It makes **read-only, unauthenticated GET requests** and checks for the most common API flaws:

- **BOLA / IDOR** — Broken Object Level Authorization, OWASP API Security #1. It fetches the same resource type with different IDs (e.g. `/api/users/1` vs `/api/users/2`) without any token and checks whether another user's data comes back.
- **Nested-resource BOLA** — the same child record served under different parent users (e.g. `/api/users/2/orders/1` returning user 1's order), which means the parent scope is not enforced.
- **Query-parameter IDOR** — object references in query strings (`/api/orders?user_id=1` vs `?user_id=2`) returning different users' records without authentication.
- **List-vs-detail field gap** — a list endpoint exposing sensitive fields (e.g. `password_hash`) that the detail endpoint for the same resource withholds.
- **Unbounded list / pagination enumeration** — a sensitive collection (`/api/users`, `/api/orders`, `/api/invoices`, `/api/customers`, `/api/accounts`) returning 100+ records in a single unauthenticated response when asked for a huge page (`?limit=10000`), or ignoring `limit` entirely, so the whole dataset can be harvested in bulk (OWASP API #4). Page-size-capped APIs and small datasets are not flagged.
- **Unauthenticated user context** — `/api/me` or `/api/profile` returning a specific user's record with no credentials at all.
- **Broken authentication** — sensitive endpoints (`/api/admin`, `/api/settings`, …) returning `200` with no credentials at all.
- **Excessive data exposure** — responses leaking password hashes (bcrypt/Argon2), JWTs, API keys, private keys, or national-ID values.
- **Verbose error disclosure** — stack traces, SQL errors, exception classes, or server file paths in error responses.

Every finding carries a severity (Critical / High / Medium / Low) so you can triage fast.

## Why BOLA matters

Broken Object Level Authorization is the **#1 risk on the OWASP API Security Top 10**. APIs routinely check *who you are* but forget to check *whether this object belongs to you* — so changing an ID in the URL hands over someone else's account, order, or invoice. It is simple to test for and devastating when missed. That is exactly what this tool automates, safely, with no writes and no login.

## Install

Requires Python 3.11 or newer. No third-party dependencies.

```bash
git clone https://github.com/MrVempiree/api-bola-scan.git
cd api-bola-scan
pip install .
```

Or run it straight from the source tree (no install needed):

```bash
PYTHONPATH=src python3 -m api_bola_scan https://api.example.com
```

## Usage

```bash
# Scan an API with the built-in common REST patterns
api-bola-scan https://api.example.com

# Enumerate routes from an OpenAPI spec instead
api-bola-scan https://api.example.com --spec openapi.json

# Custom IDs, timeout and rate limiting
api-bola-scan https://api.example.com --ids 1,2,3 --timeout 5 --delay 0.5

# Machine-readable output
api-bola-scan https://api.example.com --json
```

Exit codes: `0` = clean, `1` = findings, `2` = error (target unreachable).

### Example output

Real output from running the scanner against the local test fixture API bundled in `tests/` (run it yourself with `python3 tests/capture_output.py`):

```text
$ api-bola-scan http://127.0.0.1:8765 --delay 0
api-bola-scan 0.1.0 — target: http://127.0.0.1:8765
Routes checked: 80
Findings: 11 (worst severity: High)

[High] bola_idor — /api/users/{id}
  BOLA/IDOR (OWASP API #1): distinct user records returned unauthenticated for ids ['1', '2'] — another user's data is accessible without authorization.
  Evidence: ids ['1', '2'] returned different records (ids [1, 2])
[High] nested_bola — /api/users/{id}/orders/{orderId}
  Nested BOLA/IDOR (OWASP API #1): the same child record (id 1, owner 1) is returned under different parent ids ['1', '2'] — the parent scope is not enforced, so another user's nested resource is accessible without authorization.
  Evidence: GET /api/users/{id}/orders/{orderId} with parent ids ['1', '2'] all returned record id 1 owned by 1
[High] query_param_idor — /api/orders?user_id=
  Query-parameter IDOR (OWASP API #1): changing `user_id` returns different users' records without authentication — the object reference in the query string is not authorized.
  Evidence: GET /api/orders?user_id=<id> for ids ['1', '2'] returned distinct records referencing each requested id
[High] list_detail_field_gap — /api/users
  Excessive data exposure (OWASP API #3): the list endpoint /api/users exposes the sensitive field 'password_hash', which the detail endpoint /api/users/1 does not return — list responses leak more than the API intends to expose.
  Evidence: GET /api/users -> 200 includes 'password_hash'; GET /api/users/1 -> 200 does not
[High] unauthenticated_user_context — /api/profile
  Broken authentication: user-context endpoint returns a specific user's record (id 1) with no credentials supplied.
  Evidence: GET /api/profile -> 200 unauthenticated, record id 1
[High] excessive_data_exposure — /api/profile
  Response contains a bcrypt password hash.
  Evidence: GET /api/profile -> 200, pattern: bcrypt hash
[High] unauthenticated_user_context — /api/me
  Broken authentication: user-context endpoint returns a specific user's record (id 1) with no credentials supplied.
  Evidence: GET /api/me -> 200 unauthenticated, record id 1
[High] broken_authentication — /api/admin
  Broken authentication: sensitive endpoint returns 200 with no credentials supplied.
  Evidence: GET /api/admin -> 200 unauthenticated
[Medium] verbose_error_disclosure — /api/debug
  Response discloses verbose error detail (stack trace).
  Evidence: GET /api/debug -> 500, pattern: stack trace
[Medium] verbose_error_disclosure — /api/debug
  Response discloses verbose error detail (exception class).
  Evidence: GET /api/debug -> 500, pattern: exception class
[Medium] verbose_error_disclosure — /api/debug
  Response discloses verbose error detail (file path disclosure).
  Evidence: GET /api/debug -> 500, pattern: file path disclosure
(exit code: 1)
```

And the same run with `--json` (excerpt — full JSON in the test suite):

```json
{
  "target": "http://127.0.0.1:8765",
  "routes_checked": 80,
  "finding_count": 11,
  "worst_severity": "High",
  "errors": 0
}
```

## Demo

Run the scanner against the vulnerable fixture API bundled in `tests/`
(loopback only — no calls to real sites):

```bash
python3 tests/capture_output.py
```

Real output, trimmed — the full run checks 80 routes and reports 11 findings:

```text
api-bola-scan 0.1.0 — target: http://127.0.0.1:34449
Routes checked: 80
Findings: 11 (worst severity: High)

[High] bola_idor — /api/users/{id}
  BOLA/IDOR (OWASP API #1): distinct user records returned unauthenticated for ids ['1', '2'] — another user's data is accessible without authorization.
  Evidence: ids ['1', '2'] returned different records (ids [1, 2])
[High] broken_authentication — /api/admin
  Broken authentication: sensitive endpoint returns 200 with no credentials supplied.
  Evidence: GET /api/admin -> 200 unauthenticated
...
(exit code: 1)
```

This proves the scanner finds real BOLA/IDOR and broken-auth flaws end to
end over live HTTP — and the same scan of the clean fixture in `tests/`
reports 0 findings with exit code 0.

## How it works

1. **Route discovery** — parses an OpenAPI (v2/v3) JSON spec when `--spec` is given, otherwise probes common REST patterns (`/api/users/{id}`, `/api/orders/{id}`, `/api/admin`, `/api/profile`, …).
2. **ID enumeration probes** — fetches each ID-parameterised route with several IDs and no auth, then compares the returned records.
3. **Nested-resource probes** — fetches the same child id under different parent ids (`/api/users/1/orders/1` vs `/api/users/2/orders/1`) and flags it only when the same owned record comes back under both parents.
4. **Query-parameter probes** — fetches collection endpoints with different reference values (`?user_id=1` vs `?user_id=2`) and flags it only when the responses are distinct and each references its requested id; an ignored parameter returns identical bodies and stays silent.
5. **List-vs-detail comparison** — compares the field sets of a list endpoint and its detail endpoint and flags sensitive fields the list exposes but the detail withholds.
6. **Pagination probes** — asks each sensitive collection for `?limit=1` and then `?limit=10000` and flags it only when the huge page actually returns 100+ records (unbounded page size honoured, or pagination ignored entirely); capped pages and small datasets stay silent.
7. **Response analysis** — regex analysers scan every response for hashes, tokens, secrets, PII, and verbose error text; `/api/me` and `/api/profile` are additionally flagged when they return a specific user's record with no credentials.
8. **Severity grading** — findings are sorted worst-first; the exit code reflects the result.

A small delay between requests (`--delay`, default 0.1s) keeps the scan polite.

## Tests

pytest is not installed in this environment, so the suite uses the standard library `unittest`. It spins up local fixture APIs (stdlib `http.server`, in-process) — one vulnerable, one correctly-scoped — with planted vulnerabilities and asserts the scanner finds each one on the vulnerable fixture, stays silent on the clean fixture, and does not flag a clean endpoint. No network calls to real third-party sites.

```bash
python3 -m unittest discover -s tests -v
```

**43 tests, 43 passing** (verified 2026-12-15, Python 3.12.3, with `PYTHONPATH=src python3 -m unittest discover -s tests`).

## Scope and limitations

- **Read-only GETs only.** The scanner never writes, deletes, creates accounts, or submits forms. It cannot find vulnerabilities that only appear on POST/PUT/DELETE flows.
- **Unauthenticated probes only.** It tests what an attacker with *no* credentials can see. Authenticated BOLA (logged in as user A, accessing user B's objects) is out of scope for this version.
- **Pattern-based detection.** Excessive-data findings come from regex patterns (hashes, JWTs, secrets); unusual or custom formats can be missed, and a finding should always be confirmed manually before reporting.
- **Differential checks have guards, not guarantees.** The nested, query-parameter and list/detail checks only fire on a positive differential (same owned record under two parents, distinct bodies referencing each requested id, a sensitive field in the list but not the detail). A shared or public resource that legitimately returns the same data to everyone is not flagged — but neither is a flaw the differential cannot see.
- **Default routes are a starting point.** Without an OpenAPI spec it probes common REST patterns; unusual route shapes need `--spec`.
- **Authorized testing only.** Only scan APIs you own or have explicit written permission to test. Unauthorised scanning may be illegal and can get accounts banned.

## How this differs from my other projects

- **[web-security-labs](https://github.com/MrVempiree/web-security-labs)** is a set of vulnerable-by-design **labs for learning** — deliberately broken apps you practice on. `api-bola-scan` is the opposite side of that: a **tester you point at a real API** to find the same classes of bug in the wild.
- **[fang-sast](https://github.com/MrVempiree/fang-sast)** is **static** source-code scanning — it reads code without running it. `api-bola-scan` is **dynamic**: it tests a live, running API over HTTP and observes real responses.

## Keywords

api security, bola, idor, broken object level authorization, appsec, pentesting, api testing, owasp api top 10, broken authentication, excessive data exposure, security scanner, python security tool, bug bounty, vulnerability scanner, rest api security.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.

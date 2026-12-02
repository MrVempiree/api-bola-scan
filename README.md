# api-bola-scan

[![CI](https://github.com/MrVempiree/api-bola-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/api-bola-scan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**API security tester — finds BOLA/IDOR, broken auth and excessive data exposure with safe unauthenticated probes.**

## What is this?

`api-bola-scan` is a small CLI (Python 3.11+, standard library only) that you point at a live API. It makes **read-only, unauthenticated GET requests** and checks for the most common API flaws:

- **BOLA / IDOR** — Broken Object Level Authorization, OWASP API Security #1. It fetches the same resource type with different IDs (e.g. `/api/users/1` vs `/api/users/2`) without any token and checks whether another user's data comes back.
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
Routes checked: 26
Findings: 6 (worst severity: High)

[High] bola_idor — /api/users/{id}
  BOLA/IDOR (OWASP API #1): distinct user records returned unauthenticated for ids ['1', '2'] — another user's data is accessible without authorization.
  Evidence: ids ['1', '2'] returned different records (ids [1, 2])
[High] excessive_data_exposure — /api/profile
  Response contains a bcrypt password hash.
  Evidence: GET /api/profile -> 200, pattern: bcrypt hash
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
  "routes_checked": 26,
  "finding_count": 6,
  "worst_severity": "High",
  "errors": 0
}
```

## How it works

1. **Route discovery** — parses an OpenAPI (v2/v3) JSON spec when `--spec` is given, otherwise probes common REST patterns (`/api/users/{id}`, `/api/orders/{id}`, `/api/admin`, `/api/profile`, …).
2. **ID enumeration probes** — fetches each ID-parameterised route with several IDs and no auth, then compares the returned records.
3. **Response analysis** — regex analysers scan every response for hashes, tokens, secrets, PII, and verbose error text.
4. **Severity grading** — findings are sorted worst-first; the exit code reflects the result.

A small delay between requests (`--delay`, default 0.1s) keeps the scan polite.

## Tests

pytest is not installed in this environment, so the suite uses the standard library `unittest`. It spins up a local fixture API (stdlib `http.server`, in-process) with planted vulnerabilities and asserts the scanner finds each one — and that a clean endpoint is *not* flagged. No network calls to real third-party sites.

```bash
python3 -m unittest discover -s tests -v
```

**12 tests, 12 passing** (verified 2026-12-02, Python 3.12.3).

## Scope and limitations

- **Read-only GETs only.** The scanner never writes, deletes, creates accounts, or submits forms. It cannot find vulnerabilities that only appear on POST/PUT/DELETE flows.
- **Unauthenticated probes only.** It tests what an attacker with *no* credentials can see. Authenticated BOLA (logged in as user A, accessing user B's objects) is out of scope for this version.
- **Pattern-based detection.** Excessive-data findings come from regex patterns (hashes, JWTs, secrets); unusual or custom formats can be missed, and a finding should always be confirmed manually before reporting.
- **Default routes are a starting point.** Without an OpenAPI spec it probes common REST patterns; unusual route shapes need `--spec`.
- **Authorized testing only.** Only scan APIs you own or have explicit written permission to test. Unauthorised scanning may be illegal and can get accounts banned.

## How this differs from my other projects

- **[web-security-labs](https://github.com/MrVempiree/web-security-labs)** is a set of vulnerable-by-design **labs for learning** — deliberately broken apps you practice on. `api-bola-scan` is the opposite side of that: a **tester you point at a real API** to find the same classes of bug in the wild.
- **[fang-sast](https://github.com/MrVempiree/fang-sast)** is **static** source-code scanning — it reads code without running it. `api-bola-scan` is **dynamic**: it tests a live, running API over HTTP and observes real responses.

## Keywords

api security, bola, idor, broken object level authorization, appsec, pentesting, api testing, owasp api top 10, broken authentication, excessive data exposure, security scanner, python security tool, bug bounty, vulnerability scanner, rest api security.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.

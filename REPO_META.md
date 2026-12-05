# REPO_META.md — api-bola-scan

- **Exact repo name:** `api-bola-scan`
- **About description (one line):** API security tester — finds BOLA/IDOR, broken auth and excessive data exposure with safe unauthenticated probes.
- **Topics (5 max):** `api-security`, `bola`, `idor`, `appsec`, `pentesting`
- **License:** MIT
- **Language:** Python 3.11+ (stdlib only, no third-party dependencies)

## Name-collision evidence

GitHub search `api-bola-scan in:name` returned 1 repo ("API-BOLA-scanner") —
ZERO exact-name matches. Verified 2026-12-02 (per task brief; no GitHub
write was attempted — the GitHub App cannot create repos, 403
"Resource not accessible by integration").

## Test status

25 tests, 25 passing (`python3 -m unittest discover -s tests -v`),
verified locally 2026-12-05 on Python 3.12.3 (pytest cross-check in a
temporary venv also passes 25/25). pytest is not installed in this
environment, so the suite uses stdlib `unittest`.

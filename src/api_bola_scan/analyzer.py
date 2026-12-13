"""Response analyzers: excessive data exposure and verbose errors."""

from __future__ import annotations

import re

# (name, regex, severity, description)
SENSITIVE_PATTERNS: list[tuple[str, str, str, str]] = [
    ("bcrypt hash", r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", "High",
     "Response contains a bcrypt password hash."),
    ("argon2 hash", r"\$argon2(?:i|d|id)\$[^\"'\s]{10,}", "High",
     "Response contains an Argon2 password hash."),
    ("md5/sha password hash field", r'"(?:password|passwd|pwd)_?hash"\s*:\s*"[0-9a-f]{32,128}"',
     "High", "Response contains a password hash field."),
    ("password field", r'"password"\s*:\s*"[^"]{1,}"', "High",
     "Response contains a plaintext password field."),
    ("jwt token", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
     "High", "Response contains a JWT token."),
    ("api key / secret field", r'"(?:api[_-]?key|api[_-]?secret|secret|access[_-]?token)"\s*:\s*"[^"]{8,}"',
     "High", "Response contains an API key, secret or access token."),
    ("private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Critical",
     "Response contains a private key."),
    ("credit card number", r"\b(?:\d[ -]?){13,16}\b", "High",
     "Response looks like it contains a credit card number."),
    ("private email address", r'"(?:personal_email|private_email)"\s*:\s*"[^"@\s]+@[^"\s]+"',
     "Medium", "Response exposes a private/personal email address."),
    ("internal id / ssn", r'"(?:ssn|social_security|aadhaar|pan_number)"\s*:\s*"[^"]+"',
     "High", "Response exposes a government / national ID value."),
]

VERBOSE_ERROR_PATTERNS: list[tuple[str, str]] = [
    ("stack trace", r"(?i)traceback|stack trace|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_./:-]+\.py:\d+\)"),
    ("sql error", r"(?i)SQL syntax|ORA-\d{5}|PG::SyntaxError|sqlite3\.OperationalError|MySQL server version"),
    ("exception class", r"(?i)(?:NullPointerException|IllegalArgumentException|RuntimeError|ValueError|KeyError)[\"':]"),
    ("framework debug page", r"(?i)werkzeug|django debug|laravel|Whoops! There was an error"),
    ("file path disclosure", r"(?i)(?:/var/www|/home/[a-z]+|C:\\\\inetpub|/usr/local/lib)[^\s\"']*"),
]

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _has_card_number(body: str) -> bool:
    for m in re.finditer(r"\b(?:\d[ -]?){13,16}\b", body):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 16 and _luhn_ok(digits):
            return True
    return False


_PLACEHOLDER_PASSWORDS = {"required", "string", "password", "changeme",
                          "example", "null", "true", "false", "********"}


def analyze_body(body: str) -> list[dict]:
    """Scan a response body for sensitive-data and verbose-error patterns."""
    findings: list[dict] = []
    for name, pattern, severity, description in SENSITIVE_PATTERNS:
        if name == "credit card number":
            matched = _has_card_number(body)
        elif name == "password field":
            m = re.search(r'"password"\s*:\s*"([^"]{1,})"', body)
            matched = bool(m) and m.group(1).lower() not in _PLACEHOLDER_PASSWORDS
        else:
            matched = bool(re.search(pattern, body))
        if matched:
            findings.append({
                "type": "excessive_data_exposure",
                "check": name,
                "severity": severity,
                "description": description,
            })
    for name, pattern in VERBOSE_ERROR_PATTERNS:
        if re.search(pattern, body):
            findings.append({
                "type": "verbose_error_disclosure",
                "check": name,
                "severity": "Medium",
                "description": f"Response discloses verbose error detail ({name}).",
            })
    return findings


def worst_severity(findings: list[dict]) -> str:
    """Return the highest severity among findings, or 'Clean'."""
    if not findings:
        return "Clean"
    return max((f["severity"] for f in findings), key=lambda s: SEVERITY_RANK.get(s, 0))

"""Core scanner: safe, read-only, unauthenticated GET probes."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from .analyzer import analyze_body
from .discovery import COMMON_PATTERNS, DEFAULT_IDS, discover_routes

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

# Nested-resource templates: a parent id scopes a child resource.
# `{id}` is the parent (user) id, `{orderId}` the child id.
NESTED_PATTERNS = [
    "/api/users/{id}/orders/{orderId}",
    "/api/users/{id}/invoices/{orderId}",
]

# Owner/reference keys recognised in JSON responses.
OWNER_KEYS = ("user_id", "owner_id", "userId", "owner", "customer_id",
              "account_id")

# Collection endpoints + query parameters probed for object references.
QUERY_PARAM_PATHS = ["/api/orders", "/api/invoices", "/api/users"]
QUERY_PARAMS = ["user_id", "owner", "owner_id", "account_id", "userId"]

# Resources compared list-endpoint vs detail-endpoint for field gaps.
LIST_RESOURCES = ["/api/users", "/api/orders", "/api/invoices",
                  "/api/customers", "/api/accounts"]

# Field names that must never appear in a list response unless the detail
# endpoint exposes them too. Ordinary fields (name, email, ...) never fire.
SENSITIVE_FIELD_NAMES = {
    "password_hash", "passwd_hash", "pwd_hash", "password",
    "ssn", "social_security", "aadhaar", "pan_number",
    "api_key", "api_secret", "secret", "access_token", "private_key",
    "personal_email", "private_email", "credit_card", "card_number",
}

# Endpoints that answer "who am I" — returning a specific user's record
# here with no credentials is broken authentication of its own kind.
USER_CONTEXT_PATHS = ("/api/me", "/api/profile")


class ScanError(Exception):
    """Raised when the target cannot be reached at all."""


def _get(url: str, timeout: float) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "api-bola-scan/0.1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(1_048_576).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(1_048_576).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ScanError(str(exc)) from exc


def _parse_json(body: str):
    """Best-effort JSON parse; None when the body is not JSON."""
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _owner_value(record: dict):
    """Value of the first owner/reference key present, else None."""
    if not isinstance(record, dict):
        return None
    for key in OWNER_KEYS:
        if key in record:
            return record[key]
    return None


def _references_id(data, ident: str) -> bool:
    """True when ``ident`` appears as the value of an owner/id key.

    Walks dicts and lists recursively; matches the id as a string or as
    an int so `"user_id": 1` and `"user_id": "1"` both count.
    """
    wanted = {ident, str(ident)}
    try:
        wanted.add(int(ident))
    except ValueError:
        pass
    if isinstance(data, dict):
        for key, value in data.items():
            if key in OWNER_KEYS or key == "id":
                if value in wanted:
                    return True
            if _references_id(value, ident):
                return True
        return False
    if isinstance(data, list):
        return any(_references_id(item, ident) for item in data)
    return False


def _top_level_fields(data) -> set[str]:
    """Union of top-level keys of the objects in a JSON list response."""
    fields: set[str] = set()
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                fields |= set(item.keys())
    elif isinstance(data, dict):
        fields |= set(data.keys())
    return fields


def _is_user_object(body: str) -> dict | None:
    """Best-effort parse of a JSON object that looks like a user record."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return None
    if isinstance(data, dict) and ("id" in data or "email" in data or "name" in data):
        return data
    return None


def scan(base_url: str, spec: str | None = None, ids: list[str] | None = None,
         timeout: float = 10.0, delay: float = 0.1) -> dict:
    """Run the probe suite against ``base_url`` and return a report dict.

    Only unauthenticated GET requests are made. No writes, no account
    creation, nothing destructive.
    """
    base_url = base_url.rstrip("/")
    ids = ids or DEFAULT_IDS
    routes = discover_routes(base_url, spec=spec, ids=ids, timeout=timeout)
    findings: list[dict] = []
    checked: list[dict] = []
    errors = 0

    # --- BOLA / IDOR: same resource type, different ids, no auth ----------
    # Group the id-parameterised routes by their template.
    templates = [p for p in (COMMON_PATTERNS if spec is None else
                             discover_routes(base_url, spec=spec, ids=["{id}"],
                                             timeout=timeout))
                 if "{id}" in p]
    # When a spec is used, templates come from the spec; otherwise common ones.
    seen_templates: set[str] = set()
    for template in templates:
        if template in seen_templates:
            continue
        seen_templates.add(template)
        records: dict[str, dict] = {}
        for ident in ids:
            path = template.replace("{id}", ident)
            for placeholder in ("{userId}", "{user_id}", "{orderId}",
                                "{customerId}", "{accountId}"):
                path = path.replace(placeholder, ident)
            try:
                status, body = _get(base_url + path, timeout)
            except ScanError:
                errors += 1
                continue
            time.sleep(delay)
            checked.append({"path": path, "status": status})
            record = _is_user_object(body) if status == 200 else None
            if record is not None:
                records[ident] = record
        if len(records) >= 2:
            values = list(records.values())
            distinct = {json.dumps(v, sort_keys=True) for v in values}
            if len(distinct) > 1:
                findings.append({
                    "type": "bola_idor",
                    "check": "different-user data without auth",
                    "severity": "High",
                    "path": template,
                    "description": (
                        "BOLA/IDOR (OWASP API #1): distinct user records "
                        f"returned unauthenticated for ids {sorted(records)} — "
                        "another user's data is accessible without authorization."
                    ),
                    "evidence": f"ids {sorted(records)} returned different "
                                f"records (ids {[r.get('id') for r in values]})",
                })

    # --- Nested-resource BOLA: parent scope ignored ----------------------
    # Same child id under two different parent ids. Fires only when both
    # responses are 200 JSON objects for the SAME child id with the SAME
    # owner — i.e. user 1's order served under user 2's path. No owner
    # field, or correctly scoped records, stay silent.
    for template in NESTED_PATTERNS:
        child_id = ids[0]
        records: dict[str, dict] = {}
        for parent_id in ids:
            path = template.replace("{id}", parent_id).replace("{orderId}",
                                                              child_id)
            try:
                status, body = _get(base_url + path, timeout)
            except ScanError:
                errors += 1
                continue
            time.sleep(delay)
            checked.append({"path": path, "status": status})
            if status == 200:
                record = _parse_json(body)
                if isinstance(record, dict) and "id" in record:
                    records[parent_id] = record
        if len(records) >= 2:
            first = next(iter(records.values()))
            owner = _owner_value(first)
            if owner is not None and all(
                    r.get("id") == first.get("id")
                    and _owner_value(r) == owner
                    for r in records.values()):
                findings.append({
                    "type": "nested_bola",
                    "check": "nested resource served across parent users",
                    "severity": "High",
                    "path": template,
                    "description": (
                        "Nested BOLA/IDOR (OWASP API #1): the same child "
                        f"record (id {first.get('id')}, owner {owner}) is "
                        f"returned under different parent ids "
                        f"{sorted(records)} — the parent scope is not "
                        "enforced, so another user's nested resource is "
                        "accessible without authorization."
                    ),
                    "evidence": f"GET {template} with parent ids "
                                f"{sorted(records)} all returned record id "
                                f"{first.get('id')} owned by {owner}",
                })

    # --- Query-parameter object reference (?user_id= / ?owner= ...) -------
    # Fire only when both values return 200 JSON, the bodies are distinct,
    # and each body references its requested id. An ignored parameter
    # returns identical bodies and stays silent.
    for path in QUERY_PARAM_PATHS:
        for param in QUERY_PARAMS:
            responses: dict[str, tuple[str, object]] = {}
            for ident in ids:
                query_path = f"{path}?{param}={ident}"
                try:
                    status, body = _get(base_url + query_path, timeout)
                except ScanError:
                    errors += 1
                    continue
                time.sleep(delay)
                checked.append({"path": query_path, "status": status})
                if status == 200:
                    data = _parse_json(body)
                    if data is not None:
                        responses[ident] = (body, data)
            if len(responses) >= 2:
                bodies = {body for body, _ in responses.values()}
                if len(bodies) > 1 and all(
                        _references_id(data, ident)
                        for ident, (_, data) in responses.items()):
                    findings.append({
                        "type": "query_param_idor",
                        "check": "query-parameter object reference",
                        "severity": "High",
                        "path": f"{path}?{param}=",
                        "description": (
                            "Query-parameter IDOR (OWASP API #1): changing "
                            f"`{param}` returns different users' records "
                            "without authentication — the object reference "
                            "in the query string is not authorized."
                        ),
                        "evidence": f"GET {path}?{param}=<id> for ids "
                                    f"{sorted(responses)} returned distinct "
                                    "records referencing each requested id",
                    })

    # --- List-vs-detail field gap: list leaks sensitive fields -----------
    # Fire once per sensitive field present in the list response but absent
    # from the detail response of the same resource. Both endpoints must
    # answer 200 JSON; ordinary fields never fire.
    for resource in LIST_RESOURCES:
        detail_path = f"{resource}/{ids[0]}"
        try:
            list_status, list_body = _get(base_url + resource, timeout)
        except ScanError:
            errors += 1
            continue
        time.sleep(delay)
        checked.append({"path": resource, "status": list_status})
        try:
            detail_status, detail_body = _get(base_url + detail_path, timeout)
        except ScanError:
            errors += 1
            continue
        time.sleep(delay)
        checked.append({"path": detail_path, "status": detail_status})
        if list_status != 200 or detail_status != 200:
            continue
        list_data = _parse_json(list_body)
        detail_data = _parse_json(detail_body)
        if not isinstance(list_data, list) or not isinstance(detail_data, dict):
            continue
        leaked = sorted((_top_level_fields(list_data)
                         - set(detail_data.keys())) & SENSITIVE_FIELD_NAMES)
        for field in leaked:
            findings.append({
                "type": "list_detail_field_gap",
                "check": f"list endpoint exposes '{field}'",
                "severity": "High",
                "path": resource,
                "description": (
                    "Excessive data exposure (OWASP API #3): the list "
                    f"endpoint {resource} exposes the sensitive field "
                    f"'{field}', which the detail endpoint "
                    f"{detail_path} does not return — list responses leak "
                    "more than the API intends to expose."
                ),
                "evidence": f"GET {resource} -> 200 includes '{field}'; "
                            f"GET {detail_path} -> 200 does not",
            })

    # --- Per-route checks: broken auth, excessive data, verbose errors ---
    probed: set[str] = set()
    for path in routes:
        if path in probed:
            continue
        probed.add(path)
        try:
            status, body = _get(base_url + path, timeout)
        except ScanError:
            errors += 1
            continue
        time.sleep(delay)
        checked.append({"path": path, "status": status})
        if status != 200:
            # Error responses are exactly where verbose errors leak:
            # still analyse them, but only for verbose-error disclosure.
            for item in analyze_body(body):
                if item["type"] != "verbose_error_disclosure":
                    continue
                item = dict(item)
                item["path"] = path
                item["evidence"] = f"GET {path} -> {status}, pattern: {item['check']}"
                findings.append(item)
            continue
        # Broken authentication: sensitive route answers 200 with no token.
        if path.rstrip("/").endswith(("/admin", "/admin/users", "/settings")):
            findings.append({
                "type": "broken_authentication",
                "check": "sensitive endpoint returns 200 without auth",
                "severity": "High",
                "path": path,
                "description": "Broken authentication: sensitive endpoint "
                               "returns 200 with no credentials supplied.",
                "evidence": f"GET {path} -> 200 unauthenticated",
            })
        # Unauthenticated user context: /api/me or /api/profile returning a
        # specific user's record with no credentials. Generic or empty
        # responses never fire.
        if path.rstrip("/") in USER_CONTEXT_PATHS:
            record = _is_user_object(body)
            if (record is not None and "id" in record
                    and ("email" in record or "name" in record)):
                findings.append({
                    "type": "unauthenticated_user_context",
                    "check": "user-context endpoint returns a user record "
                             "without auth",
                    "severity": "High",
                    "path": path,
                    "description": (
                        "Broken authentication: user-context endpoint "
                        "returns a specific user's record (id "
                        f"{record.get('id')}) with no credentials supplied."
                    ),
                    "evidence": f"GET {path} -> 200 unauthenticated, "
                                f"record id {record.get('id')}",
                })
        for item in analyze_body(body):
            item = dict(item)
            item["path"] = path
            item["evidence"] = f"GET {path} -> 200, pattern: {item['check']}"
            findings.append(item)

    findings.sort(key=lambda f: SEVERITY_RANK.get(f["severity"], 0), reverse=True)
    worst = "Clean"
    if findings:
        worst = max((f["severity"] for f in findings),
                    key=lambda s: SEVERITY_RANK.get(s, 0))
    return {
        "target": base_url,
        "routes_checked": len(checked),
        "findings": findings,
        "finding_count": len(findings),
        "worst_severity": worst,
        "errors": errors,
    }


def exit_code(report: dict) -> int:
    """0 = clean, 1 = findings, 2 = error (target unreachable / scan failed)."""
    if report["errors"] and not report["findings"]:
        return 2  # partial scan with no findings is inconclusive, not clean
    if report["findings"]:
        return 1
    return 0

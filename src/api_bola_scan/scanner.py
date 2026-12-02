"""Core scanner: safe, read-only, unauthenticated GET probes."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from .analyzer import analyze_body
from .discovery import COMMON_PATTERNS, DEFAULT_IDS, discover_routes

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


class ScanError(Exception):
    """Raised when the target cannot be reached at all."""


def _get(url: str, timeout: float) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "api-bola-scan/0.1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ScanError(str(exc)) from exc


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
    if report["errors"] and not report["findings"] and report["routes_checked"] == 0:
        return 2
    if report["findings"]:
        return 1
    return 0

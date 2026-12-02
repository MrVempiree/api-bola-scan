"""Route discovery: OpenAPI specs and common REST patterns."""

from __future__ import annotations

import json
import urllib.request

# Common REST resource patterns probed when no OpenAPI spec is given.
# `{id}` is replaced with each enumerated id.
COMMON_PATTERNS = [
    "/api/users/{id}",
    "/api/orders/{id}",
    "/api/customers/{id}",
    "/api/accounts/{id}",
    "/api/invoices/{id}",
    "/api/profile",
    "/api/me",
    "/api/admin",
    "/api/admin/users",
    "/api/settings",
    "/api/debug",
]

DEFAULT_IDS = ["1", "2"]


def load_openapi_paths(spec_path: str) -> list[str]:
    """Parse an OpenAPI (v2/v3) JSON file and return its GET paths."""
    with open(spec_path, encoding="utf-8") as fh:
        spec = json.load(fh)
    paths: list[str] = []
    for path, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        if "get" in methods:
            paths.append(path)
    return paths


def load_openapi_url(spec_url: str, timeout: float = 10.0) -> list[str]:
    """Fetch an OpenAPI JSON document from a URL and return its GET paths."""
    req = urllib.request.Request(spec_url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        spec = json.loads(resp.read().decode("utf-8"))
    paths: list[str] = []
    for path, methods in (spec.get("paths") or {}).items():
        if isinstance(methods, dict) and "get" in methods:
            paths.append(path)
    return paths


def expand_paths(paths: list[str], ids: list[str]) -> list[str]:
    """Expand `{id}` / `{userId}` style placeholders with each id."""
    expanded: list[str] = []
    for path in paths:
        if "{" in path:
            for ident in ids:
                out = path
                for placeholder in ("{id}", "{userId}", "{user_id}",
                                    "{orderId}", "{customerId}", "{accountId}"):
                    out = out.replace(placeholder, ident)
                # Any remaining placeholder: substitute the id too.
                while "{" in out and "}" in out:
                    start = out.index("{")
                    end = out.index("}", start)
                    out = out[:start] + ident + out[end + 1:]
                expanded.append(out)
        else:
            expanded.append(path)
    # Deduplicate, preserve order.
    return list(dict.fromkeys(expanded))


def discover_routes(base_url: str, spec: str | None = None,
                    ids: list[str] | None = None,
                    timeout: float = 10.0) -> list[str]:
    """Return the list of concrete paths to probe.

    With an OpenAPI spec (local file or http(s) URL) the spec's GET paths
    are enumerated; otherwise the common REST patterns are used.
    """
    ids = ids or DEFAULT_IDS
    if spec:
        if spec.startswith(("http://", "https://")):
            paths = load_openapi_url(spec, timeout=timeout)
        else:
            paths = load_openapi_paths(spec)
    else:
        paths = list(COMMON_PATTERNS)
    return expand_paths(paths, ids)

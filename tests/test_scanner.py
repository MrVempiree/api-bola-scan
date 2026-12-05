"""Tests for api-bola-scan against a local fixture API.

The fixture is an in-process stdlib http.server with planted vulns.
No network calls to real third-party sites are made.
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from api_bola_scan.analyzer import analyze_body  # noqa: E402
from api_bola_scan.cli import main  # noqa: E402
from api_bola_scan.discovery import discover_routes, load_openapi_paths  # noqa: E402
from api_bola_scan.scanner import exit_code, scan  # noqa: E402

FAKE_HASH = "$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWX1234567890ab"

USERS = {
    "1": {"id": 1, "name": "Alice", "email": "alice@example.com"},
    "2": {"id": 2, "name": "Bob", "email": "bob@example.com"},
}

ORDERS = {
    "1": {"id": 1, "user_id": 1, "item": "Widget", "total": 9.99},
    "2": {"id": 2, "user_id": 2, "item": "Gadget", "total": 19.99},
}


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


class FixtureHandler(BaseHTTPRequestHandler):
    """Tiny vulnerable API. Fake data only — no real credentials.

    Planted flaws: flat BOLA on /api/users/{id}; nested BOLA on
    /api/users/{id}/orders/{orderId} (user 2's path serves user 1's
    order); query-parameter IDOR on /api/orders?user_id=; a list/detail
    field gap on /api/users (the list leaks a password hash the detail
    endpoint withholds); /api/me and /api/profile answer with a real
    user record and no auth; /api/admin returns 200; /api/debug leaks
    a verbose error. /api/users/{id}/invoices/{orderId} is correctly
    scoped (404 for the other user) and /api/orders ignores every
    query parameter except user_id.
    """

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        if path in ("/api/users/1", "/api/users/2"):
            self._send(200, USERS[path.rsplit("/", 1)[1]])
        elif path == "/api/users":
            # List endpoint leaks a password hash the detail endpoint
            # does not expose.
            users = [dict(USERS["1"], password_hash=FAKE_HASH),
                     dict(USERS["2"])]
            self._send(200, users)
        elif path == "/api/users/1/orders/1":
            self._send(200, ORDERS["1"])
        elif path == "/api/users/2/orders/1":
            # Nested BOLA: user 1's order served under user 2's path.
            self._send(200, ORDERS["1"])
        elif path == "/api/users/1/orders/2":
            self._send(200, ORDERS["2"])
        elif path == "/api/users/1/invoices/1":
            self._send(200, {"id": 1, "user_id": 1, "amount": 49.99})
        elif path == "/api/orders":
            if "user_id" in query:
                # Query-parameter IDOR: each user_id returns that
                # user's orders.
                uid = query["user_id"][0]
                self._send(200, [o for o in ORDERS.values()
                                 if str(o["user_id"]) == uid])
            else:
                # Every other query parameter is ignored: identical
                # full list, so no finding for those parameters.
                self._send(200, list(ORDERS.values()))
        elif path == "/api/admin":
            self._send(200, {"panel": "admin", "users": 42})
        elif path == "/api/me":
            self._send(200, USERS["1"])
        elif path == "/api/profile":
            self._send(200, {"id": 1, "name": "Alice",
                             "password_hash": FAKE_HASH})
        elif path == "/api/debug":
            self._send(500, {"error": "Traceback (most recent call last): "
                                      "File \"/var/www/app.py\", line 42, "
                                      "in get_user\nValueError: bad id"})
        elif path == "/api/public":
            self._send(200, {"message": "ok"})
        else:
            self._send(404, {"error": "not found"})


class CleanFixtureHandler(BaseHTTPRequestHandler):
    """Correctly-scoped API: nothing the new checks look for is present.

    Both user ids return the identical public record (flat BOLA needs
    distinct records); nested orders 404 for the other user; the
    ?user_id= parameter is ignored (identical bodies); the list
    endpoint exposes no sensitive field the detail endpoint withholds;
    /api/me, /api/profile and /api/admin require auth (401).
    """

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        if path in ("/api/users/1", "/api/users/2"):
            # Identical public record for both ids: no distinct data.
            self._send(200, USERS["1"])
        elif path == "/api/users":
            self._send(200, [dict(USERS["1"]), dict(USERS["2"])])
        elif path == "/api/users/1/orders/1":
            self._send(200, ORDERS["1"])
        elif path == "/api/orders":
            # Query parameter ignored: same list whatever is asked for.
            self._send(200, list(ORDERS.values()))
        elif path in ("/api/me", "/api/profile", "/api/admin",
                      "/api/admin/users", "/api/settings"):
            self._send(401, {"error": "unauthorized"})
        elif path == "/api/debug":
            self._send(200, {"message": "ok"})
        elif path == "/api/public":
            self._send(200, {"message": "ok"})
        else:
            self._send(404, {"error": "not found"})


class NoOwnerNestedHandler(BaseHTTPRequestHandler):
    """Nested endpoint returning the same record under both parents but
    with NO owner field — the nested-BOLA guard must stay silent."""

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/api/users/1/orders/1", "/api/users/2/orders/1"):
            self._send(200, {"id": 1, "item": "Widget", "total": 9.99})
        else:
            self._send(404, {"error": "not found"})


class FixtureAPITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _start_server(FixtureHandler)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_bola_finds_different_user_data(self):
        report = scan(self.base, delay=0)
        bola = [f for f in report["findings"] if f["type"] == "bola_idor"]
        self.assertEqual(len(bola), 1)
        self.assertEqual(bola[0]["severity"], "High")

    def test_broken_auth_admin_returns_200(self):
        report = scan(self.base, delay=0)
        auth = [f for f in report["findings"]
                if f["type"] == "broken_authentication"]
        self.assertEqual(len(auth), 1)
        self.assertEqual(auth[0]["path"], "/api/admin")

    def test_excessive_data_exposure_hash_leak(self):
        report = scan(self.base, delay=0)
        leaks = [f for f in report["findings"]
                 if f["type"] == "excessive_data_exposure"
                 and f["check"] == "bcrypt hash"]
        self.assertEqual(len(leaks), 1)
        self.assertEqual(leaks[0]["path"], "/api/profile")

    def test_verbose_error_disclosure(self):
        report = scan(self.base, delay=0)
        verbose = [f for f in report["findings"]
                   if f["type"] == "verbose_error_disclosure"]
        self.assertTrue(verbose, "debug endpoint should be flagged")

    def test_clean_endpoint_not_flagged(self):
        report = scan(self.base, delay=0)
        flagged = [f for f in report["findings"]
                   if f.get("path") == "/api/public"]
        self.assertEqual(flagged, [])

    def test_exit_codes(self):
        report = scan(self.base, delay=0)
        self.assertEqual(exit_code(report), 1)  # findings present
        clean = {"findings": [], "errors": 0, "routes_checked": 3}
        self.assertEqual(exit_code(clean), 0)
        failed = {"findings": [], "errors": 1, "routes_checked": 0}
        self.assertEqual(exit_code(failed), 2)

    def test_analyzer_detects_jwt_and_private_key(self):
        body = json.dumps({"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                           "key": "-----BEGIN RSA " "PRIVATE KEY-----"})
        checks = {f["check"] for f in analyze_body(body)}
        self.assertIn("jwt token", checks)
        self.assertIn("private key", checks)

    def test_analyzer_clean_body(self):
        self.assertEqual(analyze_body('{"message": "ok"}'), [])

    def test_discovery_openapi_spec(self):
        spec_path = os.path.join(os.path.dirname(__file__),
                                 "openapi.json")
        with open(spec_path, "w", encoding="utf-8") as fh:
            json.dump({"openapi": "3.0.0",
                       "paths": {"/api/users/{id}": {"get": {}},
                                 "/api/items": {"get": {}},
                                 "/api/orders": {"post": {}},
                                 "/api/delete": {"delete": {}}}}, fh)
        try:
            routes = discover_routes(self.base, spec=spec_path, ids=["1", "2"])
            self.assertIn("/api/users/1", routes)
            self.assertIn("/api/users/2", routes)
            self.assertIn("/api/items", routes)
            self.assertNotIn("/api/delete", routes)
        finally:
            os.remove(spec_path)

    def test_discovery_default_patterns(self):
        routes = discover_routes(self.base)
        self.assertIn("/api/users/1", routes)
        self.assertIn("/api/users/2", routes)
        self.assertIn("/api/admin", routes)

    def test_cli_json_flag_returns_findings(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([self.base, "--json", "--delay", "0"])
        self.assertEqual(code, 1)
        report = json.loads(buf.getvalue())
        self.assertGreater(report["finding_count"], 0)
        self.assertEqual(report["worst_severity"], "High")

    def test_cli_unreachable_target_exits_2(self):
        code = main(["http://127.0.0.1:1", "--delay", "0", "--timeout", "1"])
        self.assertEqual(code, 2)

    # --- New checks: fire on the vulnerable fixture ---------------------

    def test_nested_bola_cross_user_order(self):
        report = scan(self.base, delay=0)
        nested = [f for f in report["findings"]
                  if f["type"] == "nested_bola"]
        self.assertEqual(len(nested), 1)
        self.assertEqual(nested[0]["severity"], "High")
        self.assertEqual(nested[0]["path"],
                         "/api/users/{id}/orders/{orderId}")

    def test_query_param_idor_user_id(self):
        report = scan(self.base, delay=0)
        qp = [f for f in report["findings"]
              if f["type"] == "query_param_idor"]
        self.assertEqual(len(qp), 1)
        self.assertEqual(qp[0]["severity"], "High")
        self.assertEqual(qp[0]["path"], "/api/orders?user_id=")

    def test_list_detail_field_gap_password_hash(self):
        report = scan(self.base, delay=0)
        gaps = [f for f in report["findings"]
                if f["type"] == "list_detail_field_gap"]
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["severity"], "High")
        self.assertEqual(gaps[0]["path"], "/api/users")
        self.assertIn("password_hash", gaps[0]["check"])

    def test_unauthenticated_user_context(self):
        report = scan(self.base, delay=0)
        ctx = [f for f in report["findings"]
               if f["type"] == "unauthenticated_user_context"]
        self.assertEqual(len(ctx), 2)
        self.assertEqual({f["path"] for f in ctx},
                         {"/api/me", "/api/profile"})
        self.assertTrue(all(f["severity"] == "High" for f in ctx))

    def test_new_checks_do_not_change_flat_bola_count(self):
        # The nested check must not leak into the flat BOLA count.
        report = scan(self.base, delay=0)
        bola = [f for f in report["findings"] if f["type"] == "bola_idor"]
        self.assertEqual(len(bola), 1)

    def test_new_checks_do_not_change_broken_auth_count(self):
        # The user-context check must not leak into broken-auth count.
        report = scan(self.base, delay=0)
        auth = [f for f in report["findings"]
                if f["type"] == "broken_authentication"]
        self.assertEqual(len(auth), 1)


class CleanFixtureAPITestCase(unittest.TestCase):
    """Every new check must stay silent on a correctly-scoped API."""

    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _start_server(CleanFixtureHandler)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_clean_fixture_no_findings(self):
        report = scan(self.base, delay=0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["worst_severity"], "Clean")
        self.assertEqual(exit_code(report), 0)

    def test_clean_nested_bola_silent(self):
        report = scan(self.base, delay=0)
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "nested_bola"], [])

    def test_clean_query_param_silent(self):
        report = scan(self.base, delay=0)
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "query_param_idor"], [])

    def test_clean_list_detail_silent(self):
        report = scan(self.base, delay=0)
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "list_detail_field_gap"], [])

    def test_clean_user_context_silent(self):
        report = scan(self.base, delay=0)
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "unauthenticated_user_context"], [])

    def test_clean_broken_auth_and_bola_silent(self):
        report = scan(self.base, delay=0)
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "bola_idor"], [])
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "broken_authentication"], [])


class NestedBolaGuardTestCase(unittest.TestCase):
    """False-positive guard: a nested record with NO owner field must
    not be flagged, even when served identically under both parents."""

    def test_nested_bola_silent_without_owner_field(self):
        server, base = _start_server(NoOwnerNestedHandler)
        try:
            report = scan(base, delay=0)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual([f for f in report["findings"]
                          if f["type"] == "nested_bola"], [])
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()

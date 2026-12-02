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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from api_bola_scan.analyzer import analyze_body  # noqa: E402
from api_bola_scan.cli import main  # noqa: E402
from api_bola_scan.discovery import discover_routes, load_openapi_paths  # noqa: E402
from api_bola_scan.scanner import exit_code, scan  # noqa: E402

FAKE_HASH = "$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWX1234567890ab"


class FixtureHandler(BaseHTTPRequestHandler):
    """Tiny vulnerable API. Fake data only — no real credentials."""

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
        if self.path == "/api/users/1":
            self._send(200, {"id": 1, "name": "Alice",
                             "email": "alice@example.com"})
        elif self.path == "/api/users/2":
            self._send(200, {"id": 2, "name": "Bob",
                             "email": "bob@example.com"})
        elif self.path == "/api/admin":
            self._send(200, {"panel": "admin", "users": 42})
        elif self.path == "/api/profile":
            self._send(200, {"id": 1, "name": "Alice",
                             "password_hash": FAKE_HASH})
        elif self.path == "/api/debug":
            self._send(500, {"error": "Traceback (most recent call last): "
                                      "File \"/var/www/app.py\", line 42, "
                                      "in get_user\nValueError: bad id"})
        elif self.path == "/api/public":
            self._send(200, {"message": "ok"})
        else:
            self._send(404, {"error": "not found"})


class FixtureAPITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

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


if __name__ == "__main__":
    unittest.main()

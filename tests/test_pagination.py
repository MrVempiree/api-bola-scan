"""Unbounded list / pagination enumeration check.

Fixture API (loopback only, fake data):
- /api/customers honours any `limit` over a 250-record dataset
  (unbounded page size -> must fire).
- /api/invoices ignores pagination and always returns 120 records
  (no pagination at all -> must fire).
- /api/accounts caps the page at 50 however large `limit` is
  (correct behaviour -> must stay silent).
- /api/users is a small 2-record dataset (below threshold -> silent).
- /api/orders returns an envelope {"data": [...]} of 150 records for
  a huge limit (envelope shape -> must fire).
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from api_bola_scan.scanner import (  # noqa: E402
    _collection_items,
    _is_unbounded_list,
    scan,
)


def _records(n):
    return [{"id": i + 1, "name": f"record-{i + 1}"} for i in range(n)]


class PaginationFixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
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
        try:
            limit = int(query.get("limit", ["20"])[0])
        except ValueError:
            limit = 20
        if path == "/api/customers":
            self._send(200, _records(250)[:limit])
        elif path == "/api/invoices":
            self._send(200, _records(120))  # limit ignored entirely
        elif path == "/api/accounts":
            self._send(200, _records(250)[:min(limit, 50)])  # capped
        elif path == "/api/users":
            self._send(200, _records(2)[:limit])  # small dataset
        elif path == "/api/orders":
            self._send(200, {"data": _records(150)[:limit],
                             "total": 150})
        else:
            self._send(404, {"error": "not found"})


class CollectionItemsTestCase(unittest.TestCase):
    def test_bare_list(self):
        self.assertEqual(_collection_items([1, 2]), [1, 2])

    def test_envelope_shapes(self):
        for key in ("data", "items", "results", "records"):
            self.assertEqual(_collection_items({key: [1]}), [1])

    def test_non_collections_return_none(self):
        self.assertIsNone(_collection_items({"id": 1, "name": "Alice"}))
        self.assertIsNone(_collection_items({"total": 5000}))
        self.assertIsNone(_collection_items("not json"))
        self.assertIsNone(_collection_items(None))


class UnboundedDecisionTestCase(unittest.TestCase):
    def test_honoured_huge_limit_fires(self):
        self.assertTrue(_is_unbounded_list(1, 250))

    def test_ignored_pagination_fires(self):
        self.assertTrue(_is_unbounded_list(120, 120))

    def test_capped_page_stays_silent(self):
        self.assertFalse(_is_unbounded_list(1, 50))

    def test_threshold_boundary(self):
        self.assertFalse(_is_unbounded_list(1, 99))
        self.assertTrue(_is_unbounded_list(1, 100))

    def test_missing_huge_response_stays_silent(self):
        self.assertFalse(_is_unbounded_list(1, None))
        self.assertFalse(_is_unbounded_list(None, None))


class PaginationScanTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         PaginationFixtureHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls.report = scan(cls.base, delay=0)
        cls.flagged = {f["path"] for f in cls.report["findings"]
                       if f["type"] == "unbounded_list_enumeration"}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_unbounded_limit_flagged(self):
        self.assertIn("/api/customers", self.flagged)

    def test_ignored_pagination_flagged(self):
        self.assertIn("/api/invoices", self.flagged)

    def test_envelope_collection_flagged(self):
        self.assertIn("/api/orders", self.flagged)

    def test_capped_and_small_collections_silent(self):
        self.assertNotIn("/api/accounts", self.flagged)
        self.assertNotIn("/api/users", self.flagged)
        self.assertEqual(len(self.flagged), 3)

    def test_severity_and_evidence(self):
        finding = next(f for f in self.report["findings"]
                       if f["path"] == "/api/customers")
        self.assertEqual(finding["severity"], "Medium")
        self.assertIn("limit=10000", finding["evidence"])
        self.assertIn("250 records", finding["evidence"])


if __name__ == "__main__":
    unittest.main()

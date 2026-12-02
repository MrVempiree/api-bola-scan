"""Run the fixture API + CLI once to capture real output for the README."""
import os
import sys
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from test_scanner import FixtureHandler  # noqa: E402
from api_bola_scan.cli import main  # noqa: E402

server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{port}"
print(f"Fixture API running at {base}\n")
print("=== $ api-bola-scan", base, "--delay 0 ===")
code = main([base, "--delay", "0"])
print(f"\n(exit code: {code})\n")
print("=== $ api-bola-scan", base, "--json --delay 0 (truncated to findings) ===")
code = main([base, "--json", "--delay", "0"])
print(f"\n(exit code: {code})")
server.shutdown()

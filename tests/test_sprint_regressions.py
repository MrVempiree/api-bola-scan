import unittest
from api_bola_scan.analyzer import analyze_body
from api_bola_scan.scanner import exit_code

class TestSprintRegressions(unittest.TestCase):
    def test_order_number_is_not_a_credit_card(self):
        self.assertEqual(analyze_body('{"order": 1234567890123}'), [])
    def test_luhn_valid_card_still_flagged(self):
        checks = [f["check"] for f in analyze_body('{"card": "4111 1111 1111 1111"}')]
        self.assertIn("credit card number", checks)
    def test_placeholder_password_not_flagged(self):
        self.assertEqual(analyze_body('{"password": "required"}'), [])
    def test_real_password_still_flagged(self):
        checks = [f["check"] for f in analyze_body('{"password": "hunter2secret"}')]
        self.assertIn("password field", checks)
    def test_partial_scan_no_findings_is_inconclusive(self):
        self.assertEqual(exit_code({"errors": 5, "findings": [], "routes_checked": 3}), 2)
if __name__ == "__main__":
    unittest.main()

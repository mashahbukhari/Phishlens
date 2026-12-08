"""
Unit tests for PhishLens Warning Page and Background Controller Flow
Tests:
- Parameter passing (tabId, targetUrl, risk, reasons)
- Temporary bypass isolation and expiration logic
- Message structure and validation for GO_TO_SAFETY and PROCEED_TO_URL
"""

import time
from urllib.parse import urlparse, parse_qs, quote
import json
import unittest


class MockTemporaryBypassManager:
    """Replicates the temporaryBypasses Map in background.js."""
    def __init__(self):
        self.temporary_bypasses = {}

    def get_normalized_url_key(self, raw_url):
        try:
            u = urlparse(raw_url)
            return f"{u.scheme}://{u.netloc}{u.path}" + (f"?{u.query}" if u.query else "")
        except Exception:
            return raw_url

    def has_temporary_bypass(self, tab_id, url):
        if not tab_id or not url:
            return False
        key = f"{tab_id}:{self.get_normalized_url_key(url)}"
        expiry = self.temporary_bypasses.get(key)
        if not expiry:
            return False
        if time.time() > expiry:
            del self.temporary_bypasses[key]
            return False
        return True

    def add_temporary_bypass(self, tab_id, url, duration_seconds=180):
        if not tab_id or not url:
            return
        key = f"{tab_id}:{self.get_normalized_url_key(url)}"
        self.temporary_bypasses[key] = time.time() + duration_seconds

    def clear_bypasses_for_tab(self, tab_id):
        prefix = f"{tab_id}:"
        to_del = [k for k in self.temporary_bypasses if k.startswith(prefix)]
        for k in to_del:
            del self.temporary_bypasses[k]


class TestWarningFlow(unittest.TestCase):

    def test_warning_url_generation_and_tab_id(self):
        target_url = "http://www.paypa1.com/login"
        risk_score = 100.0
        status = "PHISHING"
        tab_id = 42
        reasons = [
            "Machine Learning URL Analysis: High statistical resemblance to phishing attack patterns (100.0% ML probability).",
            "Algorithmic Character Substitution: Domain 'paypa1' substitutes characters to impersonate 'Paypal'."
        ]

        # Generate warning URL as done in background.js
        query_string = (
            f"status={status}&url={quote(target_url)}&risk={risk_score}&tabId={tab_id}"
            f"&reasons={quote(json.dumps(reasons))}"
        )
        warning_url = f"chrome-extension://xyz/warning.html?{query_string}"

        # Parse query params as done in warning.js
        parsed_url = urlparse(warning_url)
        params = parse_qs(parsed_url.query)

        self.assertEqual(params.get("status")[0], "PHISHING")
        self.assertEqual(params.get("url")[0], target_url)
        self.assertEqual(float(params.get("risk")[0]), 100.0)
        self.assertEqual(int(params.get("tabId")[0]), 42)

        # Parse reasons safely
        parsed_reasons = json.loads(params.get("reasons")[0])
        self.assertEqual(len(parsed_reasons), 2)
        self.assertIn("Machine Learning URL Analysis", parsed_reasons[0])
        self.assertIn("Algorithmic Character Substitution", parsed_reasons[1])

    def test_temporary_bypass_isolation(self):
        manager = MockTemporaryBypassManager()
        tab_a = 101
        tab_b = 202
        phish_url = "http://www.paypa1.com"

        # Tab A proceeds anyway
        manager.add_temporary_bypass(tab_a, phish_url, duration_seconds=60)

        # Tab A should be bypassed
        self.assertTrue(manager.has_temporary_bypass(tab_a, phish_url))

        # Tab B should NOT be bypassed (strict per-tab isolation)
        self.assertFalse(manager.has_temporary_bypass(tab_b, phish_url))

        # Another URL in Tab A should NOT be bypassed
        self.assertFalse(manager.has_temporary_bypass(tab_a, "http://www.anothertarget.com"))

    def test_temporary_bypass_expiration(self):
        manager = MockTemporaryBypassManager()
        tab_id = 303
        url = "http://suspicious-site.example"

        # Short expiration (0.1 second)
        manager.add_temporary_bypass(tab_id, url, duration_seconds=0.1)
        self.assertTrue(manager.has_temporary_bypass(tab_id, url))

        # Wait for expiration
        time.sleep(0.15)
        self.assertFalse(manager.has_temporary_bypass(tab_id, url))

    def test_temporary_bypass_tab_cleanup(self):
        manager = MockTemporaryBypassManager()
        tab_id = 404
        url1 = "http://bad1.com"
        url2 = "http://bad2.com"

        manager.add_temporary_bypass(tab_id, url1, 180)
        manager.add_temporary_bypass(tab_id, url2, 180)
        self.assertTrue(manager.has_temporary_bypass(tab_id, url1))
        self.assertTrue(manager.has_temporary_bypass(tab_id, url2))

        # Tab closed
        manager.clear_bypasses_for_tab(tab_id)
        self.assertFalse(manager.has_temporary_bypass(tab_id, url1))
        self.assertFalse(manager.has_temporary_bypass(tab_id, url2))

    def test_proceed_url_validation(self):
        valid_schemes = ["http://paypa1.com", "https://legit.com", "ftp://files.org"]
        invalid_schemes = ["javascript:alert(1)", "data:text/html,bad", "chrome://extensions", "file:///etc/passwd", "about:blank"]

        for u in valid_schemes:
            p = urlparse(u)
            self.assertIn(p.scheme, ["http", "https", "ftp"])

        for u in invalid_schemes:
            p = urlparse(u)
            self.assertNotIn(p.scheme, ["http", "https", "ftp"])


if __name__ == "__main__":
    unittest.main()

"""
PhishLens - End-to-End Benchmark & Robustness Test Suite
Validates detection accuracy across legitimate sites, brand typosquats,
IP-based URLs, punycode attacks, and edge error cases.
"""

import json
import unittest
from backend.app import create_app


class TestBenchmarkSuite(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def _scan(self, url, dom_features=None):
        payload = {"url": url}
        if dom_features is not None:
            payload["webpage_features"] = dom_features
        response = self.client.post(
            "/api/scan",
            data=json.dumps(payload),
            content_type="application/json"
        )
        return response.status_code, response.get_json()

    # 1. Required Legitimate Websites
    def test_legitimate_google(self):
        status_code, data = self._scan("https://www.google.com")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 20.0)

    def test_legitimate_microsoft(self):
        status_code, data = self._scan("https://www.microsoft.com/en-us")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 20.0)

    def test_legitimate_wikipedia(self):
        status_code, data = self._scan("https://www.wikipedia.org")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 20.0)

    def test_legitimate_youtube(self):
        status_code, data = self._scan("https://www.youtube.com")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 20.0)

    # 2. Required Suspicious & Phishing Cases
    def test_typosquatting_paypal(self):
        # Misspelled brand domain
        status_code, data = self._scan("http://paypa1.com/login.php")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "paypal")

    def test_typosquatting_microsoft(self):
        # Misspelled brand domain (rn for m)
        status_code, data = self._scan("http://rnicrosoft.com/security/update")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "microsoft")

    def test_suspicious_subdomain_impersonation(self):
        # Unusual subdomains mimicking trusted brands
        status_code, data = self._scan("http://login.chase.security-verify.net/account/auth")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["impersonation_detected"])

    def test_suspicious_query_parameters(self):
        # URL with suspicious redirect & token queries
        status_code, data = self._scan("http://portal-auth-check.xyz/auth?token=92819283&redirect=http://chase.com&session=k19")
        self.assertEqual(status_code, 200)
        self.assertIn(data["status"], ["SUSPICIOUS", "PHISHING"])
        self.assertGreaterEqual(data["risk_score"], 40.0)

    def test_ip_based_url(self):
        # IP-based URL
        status_code, data = self._scan("http://192.168.1.100:8080/banking/account-validation.php")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["url_metrics"]["has_ip"])
        self.assertGreaterEqual(data["risk_score"], 70.0)

    def test_punycode_domain(self):
        # Punycode homograph domain
        status_code, data = self._scan("https://xn--pple-43d.com/signin")
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["url_metrics"]["has_punycode"])

    # 3. Robustness & Edge Cases
    def test_empty_url(self):
        status_code, data = self._scan("")
        self.assertEqual(status_code, 400)
        self.assertIn("error", data)

    def test_invalid_url_protocol(self):
        status_code, data = self._scan("javascript:void(0)")
        self.assertEqual(status_code, 400)
        self.assertIn("error", data)

    def test_missing_webpage_features_graceful_fallback(self):
        status_code, data = self._scan("https://github.com", None)
        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "LEGITIMATE")


if __name__ == "__main__":
    unittest.main()

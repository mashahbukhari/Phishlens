"""
PhishLens - REST API Integration Tests
Tests Flask API endpoints (/api/health, /api/scan), input validations, error handling,
model prediction responses, and stateless privacy verification.
"""

import json
import unittest
from backend.app import create_app


class TestAPI(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def test_health_endpoint(self):
        """GET /api/health should return online status and model info."""
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "online")
        self.assertTrue(data["model_loaded"])
        self.assertIn("PhishLens", data["service"])
        self.assertIn("Stateless", data["database"])

    def test_scan_legitimate_url(self):
        """POST /api/scan on legitimate URL should yield LEGITIMATE status."""
        payload = {"url": "https://www.google.com"}
        response = self.client.post(
            "/api/scan",
            data=json.dumps(payload),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 39.0)
        self.assertIn("reasons", data)
        self.assertTrue(data["privacy"]["stateless"])

    def test_scan_phishing_url_with_typosquatting(self):
        """POST /api/scan on malicious typosquat URL should yield PHISHING status."""
        payload = {
            "url": "http://paypa1-security-verification.com/login.php?token=9382",
            "webpage_features": {
                "num_login_forms": 1,
                "num_password_inputs": 1,
                "external_form_action_count": 1,
                "page_title": "PayPal Security Center"
            }
        }
        response = self.client.post(
            "/api/scan",
            data=json.dumps(payload),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 70.0)
        self.assertTrue(data["heuristic_detection"]["impersonation_detected"] or data["heuristic_detection"]["typosquatting_detected"])
        self.assertGreater(len(data["reasons"]), 0)

    def test_scan_missing_webpage_features(self):
        """Endpoint must succeed gracefully when webpage features are omitted."""
        payload = {"url": "https://en.wikipedia.org/wiki/Computer_security"}
        response = self.client.post(
            "/api/scan",
            data=json.dumps(payload),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")

    def test_scan_suspicious_alphanumeric_substitution_qa1am(self):
        """POST /api/scan on www.qa1am.com must yield SUSPICIOUS status with reasons."""
        payload = {"url": "http://www.qa1am.com"}
        response = self.client.post(
            "/api/scan",
            data=json.dumps(payload),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 40.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(any("qalam" in r.lower() or "qa1am" in r.lower() for r in data["reasons"]))

    def test_scan_nonexistent_domain(self):
        """Non-existent domains must be evaluated using URL-only features without network error."""
        payload = {"url": "http://paypal-login-security-check-93827.example"}
        response = self.client.post(
            "/api/scan",
            data=json.dumps(payload),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 70.0)

    def test_invalid_requests(self):
        """Tests validation of empty, malformed, or missing payloads."""
        # Empty body
        res1 = self.client.post("/api/scan", data="{}", content_type="application/json")
        self.assertEqual(res1.status_code, 400)

        # Non-JSON content type
        res2 = self.client.post("/api/scan", data="url=http://example.com")
        self.assertEqual(res2.status_code, 400)

        # Invalid URL scheme
        res3 = self.client.post("/api/scan", data=json.dumps({"url": "javascript:alert(1)"}), content_type="application/json")
        self.assertEqual(res3.status_code, 400)


    def test_scan_checks_structure(self):
        """Verifies that structured security checks are returned in scan output."""
        payload = {"url": "https://www.google.com"}
        response = self.client.post("/api/scan", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("checks", data)
        checks = data["checks"]
        self.assertIn("url_structure", checks)
        self.assertIn("domain_similarity", checks)
        self.assertIn("https", checks)
        self.assertIn("entropy", checks)
        self.assertIn("form_safety", checks)
        self.assertEqual(checks["https"]["status"], "pass")

    def test_non_existent_domain_url_analysis(self):
        """System must analyze complete URL even if domain does not exist."""
        payload = {"url": "http://paypal-login-security-check-93827.example"}
        response = self.client.post("/api/scan", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 70.0)
        self.assertTrue(data["heuristic_detection"]["impersonation_detected"])

    def test_https_on_typosquat_not_treated_as_legitimate(self):
        """HTTPS usage on typosquatted domain must not override threat classification."""
        payload = {"url": "https://paypa1.com/login"}
        response = self.client.post("/api/scan", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 70.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])


if __name__ == "__main__":
    unittest.main()

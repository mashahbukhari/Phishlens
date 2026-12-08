"""
PhishLens - Comprehensive 14 URL Benchmark Suite
Tests all 14 required URLs from user specification:
- Legitimate URLs (google, paypal, microsoft)
- Typosquatting URLs (paypa1, qa1am, g00gle, amaz0n, rnicrosoft)
- Phishing-style synthetic URLs (secure-login, 192.0.2.10, accounts.google.com.verify, trusted.example@evil, invoice-payment)
- Random nonexistent domain
"""

import unittest
from backend.app import create_app


class TestAllFourteenUrls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def test_01_google_official(self):
        res = self.client.post("/api/scan", json={"url": "https://www.google.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertEqual(data["risk_score"], 0.0)
        self.assertFalse(data["heuristic_detection"]["typosquatting_detected"])

    def test_02_paypal_official(self):
        res = self.client.post("/api/scan", json={"url": "https://www.paypal.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertEqual(data["risk_score"], 0.0)
        self.assertFalse(data["heuristic_detection"]["typosquatting_detected"])

    def test_03_microsoft_official(self):
        res = self.client.post("/api/scan", json={"url": "https://www.microsoft.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertEqual(data["risk_score"], 0.0)
        self.assertFalse(data["heuristic_detection"]["typosquatting_detected"])

    def test_04_paypa1(self):
        res = self.client.post("/api/scan", json={"url": "http://www.paypa1.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertEqual(data["risk_score"], 100.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "paypal")
        self.assertEqual(
            data["reasons"][0],
            "Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Paypal."
        )

    def test_05_qa1am(self):
        res = self.client.post("/api/scan", json={"url": "http://www.qa1am.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 68.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "qalam")
        self.assertEqual(
            data["reasons"][0],
            "Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Qalam."
        )

    def test_06_g00gle(self):
        res = self.client.post("/api/scan", json={"url": "http://www.g00gle.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 68.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "google")
        self.assertEqual(
            data["reasons"][0],
            "Possible typosquatting: the domain uses the number 0 instead of the letter o in a name resembling Google."
        )

    def test_07_amaz0n(self):
        res = self.client.post("/api/scan", json={"url": "http://www.amaz0n.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 68.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "amazon")
        self.assertEqual(
            data["reasons"][0],
            "Possible typosquatting: the domain uses the number 0 instead of the letter o in a name resembling Amazon."
        )

    def test_08_rnicrosoft(self):
        res = self.client.post("/api/scan", json={"url": "http://www.rnicrosoft.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 68.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "microsoft")
        self.assertEqual(
            data["reasons"][0],
            "Possible typosquatting: the domain uses 'rn' instead of the letter m in a name resembling Microsoft."
        )

    def test_09_secure_login(self):
        res = self.client.post("/api/scan", json={"url": "http://secure-login.test/account/verify"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(any("secure-login.test" in r for r in data["reasons"]))
        self.assertTrue(any("/account/verify" in r for r in data["reasons"]))

    def test_10_raw_ip(self):
        res = self.client.post("/api/scan", json={"url": "http://192.0.2.10/login/verify"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertEqual(data["risk_score"], 100.0)
        self.assertTrue(any("192.0.2.10" in r for r in data["reasons"]))

    def test_11_accounts_google_verify(self):
        res = self.client.post("/api/scan", json={"url": "http://accounts.google.com.verify.test/login"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertEqual(data["risk_score"], 100.0)
        self.assertTrue(data["heuristic_detection"]["impersonation_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "google")

    def test_12_userinfo_deception(self):
        res = self.client.post("/api/scan", json={"url": "http://trusted.example@evil.test/login"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 75.0)
        self.assertTrue(any("trusted.example" in r for r in data["reasons"]))

    def test_13_invoice_payment(self):
        res = self.client.post("/api/scan", json={"url": "http://invoice-payment.test/document/view?id=83921"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(any("invoice-payment.test" in r for r in data["reasons"]))
        self.assertTrue(any("/document/view" in r for r in data["reasons"]))

    def test_14_random_nonexistent(self):
        res = self.client.post("/api/scan", json={"url": "http://example-nonexistent-domain.test/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertFalse(data["domain_verification"]["verified"])
        self.assertEqual(data["domain_verification"]["label"], "Domain could not be verified")
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Domain Unverified")
        self.assertNotEqual(data["summary"], "Website appears authentic and safe to visit.")


if __name__ == "__main__":
    unittest.main()

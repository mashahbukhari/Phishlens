"""
PhishLens - Targeted Verification Suite for Userinfo Deception,
General Typosquatting, Nonexistent/Unverified Domains, and Official Brands.
"""

import unittest
from backend.app import create_app


class TestUserinfoAndUnverifiedDomains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    # -------------------------------------------------------------
    # 1. Userinfo (@) Deception Tests (Multiple Variations)
    # -------------------------------------------------------------
    def test_userinfo_trusted_domain_prefix(self):
        url = "http://trusted.example@evil.test/login"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 80.0)
        self.assertEqual(data["checks"]["url_structure"]["status"], "fail")
        self.assertIn("Deceptive Userinfo", data["checks"]["url_structure"]["label"])
        self.assertTrue(any("trusted.example" in r for r in data["reasons"]))
        self.assertTrue(any("evil.test" in r for r in data["reasons"]))

    def test_userinfo_brand_prefix(self):
        url = "http://google.com@attacker-site.com/auth"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 80.0)
        self.assertTrue(data["heuristic_detection"]["userinfo_deception_detected"])
        self.assertTrue(any("google.com" in r for r in data["reasons"]))

    def test_userinfo_financial_brand_prefix(self):
        url = "http://paypal.com@verify-account.info/login"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 80.0)
        self.assertTrue(data["heuristic_detection"]["userinfo_deception_detected"])

    def test_userinfo_security_keywords(self):
        url = "http://secure.login.verify@malicious-host.org/portal"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["userinfo_deception_detected"])

    def test_userinfo_with_password_credentials(self):
        url = "http://admin:secret123@evil-destination.net/signin"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")

    # -------------------------------------------------------------
    # 2. General Typosquatting Detection Tests
    # -------------------------------------------------------------
    def test_typosquatting_qa1am(self):
        url = "http://www.qa1am.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "qalam")
        self.assertTrue(
            any("uses the number 1 instead of the letter l in a name resembling Qalam" in r for r in data["reasons"])
        )

    def test_typosquatting_paypa1(self):
        url = "http://www.paypa1.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertEqual(data["risk_score"], 100.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "paypal")

    def test_typosquatting_g00gle(self):
        url = "http://www.g00gle.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "google")
        self.assertTrue(
            any("uses the number 0 instead of the letter o in a name resembling Google" in r for r in data["reasons"])
        )

    def test_typosquatting_amaz0n(self):
        url = "http://www.amaz0n.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "amazon")

    def test_typosquatting_rnicrosoft(self):
        url = "http://www.rnicrosoft.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 45.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "microsoft")
        self.assertTrue(
            any("uses 'rn' instead of the letter m in a name resembling Microsoft" in r for r in data["reasons"])
        )

    # -------------------------------------------------------------
    # 3. Nonexistent / Unverified Domain Tests
    # -------------------------------------------------------------
    def test_nonexistent_test_domain(self):
        url = "http://example-nonexistent-domain.test/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        # Must be SUSPICIOUS (never Legitimate)
        self.assertEqual(data["status"], "SUSPICIOUS")
        # Domain verification must explicitly report unverified
        self.assertIn("domain_verification", data)
        self.assertFalse(data["domain_verification"]["verified"])
        self.assertEqual(data["domain_verification"]["label"], "Domain could not be verified")
        # Domain similarity check must not say Authentic Registration
        self.assertNotEqual(data["checks"]["domain_similarity"]["label"], "Authentic Registration")
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Domain Unverified")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "warn")
        # Summary must never claim website appears authentic
        self.assertNotEqual(data["summary"], "Website appears authentic and safe to visit.")
        self.assertIn("could not be verified", data["summary"].lower())

    def test_other_unverified_rfc_domains(self):
        for unverified_url in [
            "http://sample-site.invalid/",
            "http://arbitrary-test-name.example/"
        ]:
            res = self.client.post("/api/scan", json={"url": unverified_url})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(data["status"], "SUSPICIOUS")
            self.assertFalse(data["domain_verification"]["verified"])
            self.assertEqual(data["checks"]["domain_similarity"]["label"], "Domain Unverified")

    # -------------------------------------------------------------
    # 4. Verified Legitimate Brand Websites Tests
    # -------------------------------------------------------------
    def test_legitimate_google(self):
        url = "https://www.google.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official Google")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "pass")
        self.assertEqual(data["summary"], "Website appears authentic and safe to visit.")

    def test_legitimate_paypal(self):
        url = "https://www.paypal.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official Paypal")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "pass")

    def test_legitimate_microsoft(self):
        url = "https://www.microsoft.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official Microsoft")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "pass")

    def test_legitimate_qalam(self):
        url = "https://www.qalam.com/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official Qalam")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "pass")

    def test_legitimate_nust_qalam_www(self):
        url = "https://www.qalam.nust.edu.pk/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official NUST Qalam")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "pass")
        self.assertEqual(data["summary"], "Website appears authentic and safe to visit.")

    def test_legitimate_nust_qalam_bare(self):
        url = "https://qalam.nust.edu.pk/"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official NUST Qalam")
        self.assertEqual(data["checks"]["domain_similarity"]["status"], "pass")

    def test_legitimate_nust_qalam_with_path_and_query(self):
        url = "https://qalam.nust.edu.pk/student/dashboard?sem=fall2026"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 5.0)
        self.assertEqual(data["checks"]["domain_similarity"]["label"], "Official NUST Qalam")

    def test_malicious_qalam_subdomain_on_unauthorized_host(self):
        url = "http://qalam.fake-phishing.com/login"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["impersonation_detected"])

    def test_qalam_userinfo_attack(self):
        url = "http://trusted.example@qalam.nust.edu.pk/login"
        res = self.client.post("/api/scan", json={"url": url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 80.0)
        self.assertEqual(data["checks"]["url_structure"]["status"], "fail")


if __name__ == "__main__":
    unittest.main()

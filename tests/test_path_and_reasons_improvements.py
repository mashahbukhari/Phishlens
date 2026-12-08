"""
PhishLens - URL Path Detection & Evaluation Reasons Improvement Tests

Verifies:
1. https://ams.nust.edu.pk/verify.php, https://ams.nust.edu.pk/login.php, and
   https://ams.nust.edu.pk/portal.php are NOT flagged merely because of ordinary path names
   (risk score 0.0, no false heuristic warning).
2. Ordinary path words (verify, verification, login, account, portal, document, view) do NOT
   independently increase the phishing risk score or emit heuristic threat warnings on a clean host.
3. Genuinely suspicious URLs combining verification/login paths with stronger evidence
   (brand impersonation, typosquatting, suspicious domain characteristics, unverified domains,
   userinfo deception, suspicious redirects, or external credential form leaks) ARE detected.
4. NUST subdomains are NOT blanket-whitelisted; security checks still apply generally.
5. Evaluation Reasons accurately reflect only triggered indicators, distinguish ML from heuristics,
   and display "No significant phishing indicators detected." when clean.
"""

import os
import unittest
from backend.app import create_app


class TestPathAndReasonsImprovements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()
        cls.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _scan(self, url, webpage_features=None):
        payload = {"url": url}
        if webpage_features is not None:
            payload["webpage_features"] = webpage_features
        res = self.client.post("/api/scan", json=payload)
        self.assertEqual(res.status_code, 200)
        return res.get_json()

    def test_nust_ams_verify_login_portal_not_flagged(self):
        """verify.php, login.php, and portal.php on ams.nust.edu.pk must not receive false 25/100 path penalties."""
        for url in [
            "https://ams.nust.edu.pk/verify.php",
            "https://ams.nust.edu.pk/login.php",
            "https://ams.nust.edu.pk/portal.php",
        ]:
            data = self._scan(url)
            self.assertEqual(data["status"], "LEGITIMATE", f"Expected LEGITIMATE for {url}")
            self.assertEqual(data["risk_score"], 0.0, f"Expected 0.0 risk score for {url}")
            self.assertEqual(data["heuristic_detection"]["heuristic_boost"], 0, f"Expected 0 boost for {url}")
            self.assertEqual(data["heuristic_detection"]["warnings"], [], f"Expected no warnings for {url}")
            self.assertTrue(any("encrypted" in r.lower() for r in data["reasons"]))
            self.assertEqual(data["checks"]["https"]["detail"], "Your connection to this website is encrypted.")
            self.assertFalse(any("No significant phishing indicators detected." in r for r in data["reasons"]))
            self.assertFalse(any("Sensitive Action Path" in r for r in data["reasons"]))
            self.assertFalse(any("Heuristic Threat Escalation" in r for r in data["reasons"]))
            self.assertFalse(any("Multiple warning signs" in r for r in data["reasons"]))

    def test_ordinary_paths_alone_do_not_increase_risk(self):
        """Verification, login, account, portal, or document paths alone must not increase risk on a clean host."""
        clean_paths = [
            "/verify.php",
            "/portal.php",
            "/portal",
            "/login.php",
            "/auth/login",
            "/account/verify",
            "/account-verification",
            "/account",
            "/document",
            "/view",
            "/portal/account/verify.php",
        ]
        for path in clean_paths:
            url = f"https://example.com{path}"
            data = self._scan(url)
            self.assertEqual(data["status"], "LEGITIMATE", f"Unexpected status for {url}")
            self.assertEqual(data["risk_score"], 0.0, f"Unexpected risk score for {url}")
            self.assertEqual(data["heuristic_detection"]["heuristic_boost"], 0, f"Unexpected boost for {url}")
            self.assertTrue(any("encrypted" in r.lower() for r in data["reasons"]), f"Missing natural HTTPS reason for {url}")
            self.assertFalse(any("Sensitive Action Path" in r for r in data["reasons"]), f"False path warning for {url}")
            self.assertFalse(any("High Keyword Density" in r for r in data["reasons"]), f"False density warning for {url}")

    def test_high_entropy_on_legitimate_url_not_described_as_threat(self):
        """High URL entropy alone on a legitimate URL must be explained calmly, not as a threat."""
        url = "https://ams.nust.edu.pk/course/view.php?id=78390&sesskey=9a8f7c6e5d4b3a21xYzQ1234"
        data = self._scan(url, webpage_features={"num_login_forms": 0, "num_password_inputs": 0})
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertEqual(data["checks"]["form_safety"]["detail"], "No login forms were found on this page.")
        self.assertEqual(data["checks"]["entropy"]["status"], "muted")
        self.assertIn("not a threat", data["checks"]["entropy"]["detail"].lower())
        self.assertTrue(any("does not indicate phishing on its own" in r.lower() for r in data["reasons"]))

    def test_ordinary_login_dom_does_not_trigger_false_positive_on_clean_host(self):
        """A legitimate login page with a normal same-origin login form and hidden fields must stay LEGITIMATE."""
        data = self._scan(
            "https://ams.nust.edu.pk/login.php",
            webpage_features={
                "num_login_forms": 1,
                "num_password_inputs": 1,
                "num_external_links": 3,
                "num_hidden_inputs": 2,
                "page_title": "NUST AMS Login",
                "external_form_action_count": 0,
                "has_suspicious_redirects": False,
            },
        )
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertEqual(data["risk_score"], 0.0)
        self.assertFalse(any("Sensitive Action Path" in r for r in data["reasons"]))

    def test_nust_subdomains_not_blanket_whitelisted(self):
        """Security checks must still apply to non-whitelisted institutional subdomains when genuine threats appear."""
        # 1. External password-stealing form on ams.nust.edu.pk/verify.php must still be caught
        data_dom = self._scan(
            "https://ams.nust.edu.pk/verify.php",
            webpage_features={
                "num_login_forms": 1,
                "num_password_inputs": 1,
                "external_form_action_count": 1,
            },
        )
        self.assertIn(data_dom["status"], ["SUSPICIOUS", "PHISHING"])
        self.assertGreater(data_dom["heuristic_detection"]["heuristic_boost"], 0)
        self.assertTrue(any("/verify.php" in r for r in data_dom["reasons"]))

        # 2. Userinfo deception pretending to be ams.nust.edu.pk must still be blocked as PHISHING
        data_userinfo = self._scan("http://ams.nust.edu.pk@evil.example/verify.php")
        self.assertEqual(data_userinfo["status"], "PHISHING")
        self.assertTrue(data_userinfo["heuristic_detection"]["userinfo_deception_detected"])
        self.assertTrue(any("/verify.php" in r for r in data_userinfo["reasons"]))

    def test_corroborated_suspicious_verification_and_login_urls_detected(self):
        """Suspicious URLs combining login/verification paths with stronger risk indicators must still be detected."""
        # Unverified + suspicious domain keywords + /account/verify
        data1 = self._scan("http://secure-login.test/account/verify")
        self.assertIn(data1["status"], ["SUSPICIOUS", "PHISHING"])
        self.assertTrue(any("/account/verify" in r and "Heuristic Rule" in r for r in data1["reasons"]))
        self.assertNotIn("No significant phishing indicators detected.", data1["reasons"])

        # Typosquatting brand impersonation + /verify.php
        data2 = self._scan("http://paypa1.example/verify.php")
        self.assertEqual(data2["status"], "PHISHING")
        self.assertTrue(data2["heuristic_detection"]["typosquatting_detected"])
        self.assertTrue(any("/verify.php" in r and "Heuristic Rule" in r for r in data2["reasons"]))

        # Suspicious subdomain + unverified domain + /auth/login
        data3 = self._scan("http://login.account-security.example/auth/login")
        self.assertIn(data3["status"], ["SUSPICIOUS", "PHISHING"])
        self.assertTrue(any("/auth/login" in r and "Heuristic Rule" in r for r in data3["reasons"]))

        # Suspicious open redirect query + /verify.php
        data4 = self._scan("https://example.com/verify.php?redirect=http://evil.example&token=987654")
        self.assertIn(data4["status"], ["SUSPICIOUS", "PHISHING"])
        self.assertTrue(any("/verify.php" in r and "Heuristic Rule" in r for r in data4["reasons"]))
        self.assertTrue(any("Suspicious Query/Redirect" in r for r in data4["reasons"]))

    def test_paypa1_example_typosquatting(self):
        """paypa1.example must still trigger typosquatting detection."""
        data = self._scan("paypa1.example")
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "paypal")
        self.assertTrue(any("Possible typosquatting:" in r for r in data["reasons"]))

    def test_trusted_example_at_evil_example_userinfo_deception(self):
        """trusted.example@evil.example must still trigger userinfo deception detection."""
        data = self._scan("trusted.example@evil.example")
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["userinfo_deception_detected"])
        self.assertTrue(any("Deceptive URL Userinfo:" in r for r in data["reasons"]))
        self.assertTrue(any("trusted.example" in r and "evil.example" in r for r in data["reasons"]))

    def test_punycode_homograph_detection_functional(self):
        """Punycode homograph detection must remain functional."""
        data_paypal = self._scan("https://xn--pypal-4ve.com/")
        self.assertEqual(data_paypal["status"], "PHISHING")
        self.assertTrue(data_paypal["url_metrics"]["has_punycode"])
        self.assertTrue(any("Punycode homograph attack" in r for r in data_paypal["reasons"]))

        data_apple = self._scan("https://xn--pple-43d.com/signin")
        self.assertEqual(data_apple["status"], "PHISHING")
        self.assertTrue(data_apple["url_metrics"]["has_punycode"])
        self.assertTrue(any("Punycode homograph attack" in r for r in data_apple["reasons"]))

        data_cyrillic = self._scan("https://xn--80ak6aa92e.com/")
        self.assertEqual(data_cyrillic["status"], "PHISHING")
        self.assertTrue(data_cyrillic["url_metrics"]["has_punycode"])
        self.assertEqual(data_cyrillic["heuristic_detection"]["threat_type"], "punycode_homograph")
        self.assertTrue(any("Punycode homograph attack" in r for r in data_cyrillic["reasons"]))

    def test_lightgbm_model_preserved(self):
        """Existing LightGBM model must remain loaded and intact."""
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        health = res.get_json()
        self.assertTrue(health["model_loaded"])
        self.assertEqual(health["model_type"].lower(), "lightgbm")

    def test_extension_scripts_use_natural_explanations(self):
        """popup.js and warning.js must avoid robotic boilerplate and build natural explanations from scan results."""
        popup_path = os.path.join(self.base_dir, "extension", "popup.js")
        warning_path = os.path.join(self.base_dir, "extension", "warning.js")
        with open(popup_path, "r", encoding="utf-8") as f:
            popup_code = f.read()
        with open(warning_path, "r", encoding="utf-8") as f:
            warning_code = f.read()

        self.assertIn("buildNaturalEvaluationReasons", popup_code)
        self.assertIn("No login forms were found on this page.", popup_code)
        self.assertIn("does not indicate phishing by itself", popup_code)
        for code in (popup_code, warning_code):
            self.assertNotIn("Multiple warning signs in this address suggest it may be dangerous.", code)
            self.assertNotIn("No significant phishing indicators detected.", code)


if __name__ == "__main__":
    unittest.main()

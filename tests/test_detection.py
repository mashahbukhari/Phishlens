"""
PhishLens - Unit Tests for Advanced Phishing and Brand Impersonation Detection
Validates typosquatting, brand impersonation, punycode attacks, and webpage DOM analysis.
"""

import unittest
from backend.features.brand_detection import (
    analyze_brand_impersonation,
    compute_levenshtein_distance,
    check_punycode_homographs
)
from backend.features.webpage_features import analyze_webpage_features


class TestAdvancedDetection(unittest.TestCase):

    def test_official_brand_domains(self):
        """Official domains must be recognized and marked safe."""
        google_res = analyze_brand_impersonation("https://www.google.com/search")
        ms_res = analyze_brand_impersonation("https://login.microsoft.com/auth")
        apple_res = analyze_brand_impersonation("https://apple.com/iphone")

        self.assertTrue(google_res["is_official_brand_domain"])
        self.assertFalse(google_res["impersonation_detected"])
        self.assertTrue(ms_res["is_official_brand_domain"])
        self.assertTrue(apple_res["is_official_brand_domain"])

    def test_typosquatting_detection(self):
        """Typosquatted domains mimicking brands must be flagged."""
        test_cases = [
            ("http://paypa1.com/login", "paypal"),
            ("http://rnicrosoft.com/update", "microsoft"),
            ("http://g00gle.com/drive", "google"),
            ("http://arnazon.com/deals", "amazon")
        ]
        for url, expected_brand in test_cases:
            res = analyze_brand_impersonation(url)
            self.assertTrue(res["typosquatting_detected"], f"Failed to detect typosquatting on {url}")
            self.assertEqual(res["targeted_brand"], expected_brand)
            self.assertEqual(res["severity"], "high")

    def test_brand_impersonation_in_subdomain(self):
        """Brand keywords in subdomains of unauthorized domains must be detected."""
        url = "http://paypal.account-security-update.net/signin"
        res = analyze_brand_impersonation(url)
        self.assertTrue(res["impersonation_detected"])
        self.assertEqual(res["targeted_brand"], "paypal")

    def test_brand_impersonation_in_domain_label(self):
        """Hyphenated brand names in domain labels must be detected."""
        url = "http://microsoft-support-recovery.com/login.aspx"
        res = analyze_brand_impersonation(url)
        self.assertTrue(res["impersonation_detected"])
        self.assertEqual(res["targeted_brand"], "microsoft")

    def test_punycode_homograph_detection(self):
        """Punycode homograph attacks with deceptive glyphs must be flagged."""
        # xn--pple-43d.com -> Cyrillic 'а' replacing Latin 'a'
        res = check_punycode_homographs("xn--pple-43d.com")
        self.assertTrue(res["has_punycode"])
        self.assertTrue(res["is_homograph"])

    def test_webpage_feature_analysis(self):
        """Validates detection of unsafe DOM traits like external credential submissions."""
        unsafe_dom = {
            "num_login_forms": 1,
            "num_password_inputs": 1,
            "num_external_links": 5,
            "num_hidden_inputs": 2,
            "page_title": "PayPal Security Verification",
            "external_form_action_count": 1,
            "has_suspicious_redirects": True
        }
        res = analyze_webpage_features("http://suspicious-site.xyz/login", unsafe_dom)
        self.assertTrue(res["available"])
        self.assertGreaterEqual(res["risk_boost"], 40)
        self.assertTrue(res["metrics"]["title_mismatch"])
        self.assertTrue(any("external third-party domain" in f for f in res["risk_factors"]))

    def test_webpage_feature_fallback(self):
        """System gracefully handles absent or null webpage data."""
        res = analyze_webpage_features("https://example.com", None)
        self.assertFalse(res["available"])
        self.assertEqual(res["risk_boost"], 0)
        self.assertEqual(len(res["risk_factors"]), 0)


if __name__ == "__main__":
    unittest.main()

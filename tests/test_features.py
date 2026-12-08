"""
PhishLens - Unit Tests for Feature Extraction Pipeline
Validates correctness of 25 lexical, structural, and statistical URL features.
"""

import unittest
from backend.features.url_features import (
    extract_url_features,
    extract_registered_domain_and_subdomain,
    calculate_entropy,
    is_ip_address,
    FEATURE_NAMES
)


class TestURLFeatures(unittest.TestCase):

    def test_feature_list_completeness(self):
        """Ensure all required features are present."""
        self.assertEqual(len(FEATURE_NAMES), 31)
        features = extract_url_features("https://www.example.com")
        for name in FEATURE_NAMES:
            self.assertIn(name, features)

        # Test new high-signal features
        userinfo_feat = extract_url_features("http://user@evil.test/login")
        self.assertEqual(userinfo_feat["has_userinfo"], 1.0)
        self.assertEqual(userinfo_feat["path_has_sensitive_keyword"], 1.0)

        domain_kw_feat = extract_url_features("http://secure-login.test/verify")
        self.assertEqual(domain_kw_feat["domain_has_suspicious_keyword"], 1.0)

        # Test brand similarity and char substitution
        paypa1_feat = extract_url_features("http://www.paypa1.com")
        self.assertGreater(paypa1_feat["brand_similarity"], 0.7)
        self.assertGreater(paypa1_feat["char_substitution_rate"], 0.0)

        google_feat = extract_url_features("https://www.google.com")
        self.assertEqual(google_feat["brand_similarity"], 0.0)
        self.assertEqual(google_feat["char_substitution_rate"], 0.0)

    def test_https_detection(self):
        https_feat = extract_url_features("https://secure.bank.com")
        http_feat = extract_url_features("http://insecure.bank.com")
        self.assertEqual(https_feat["has_https"], 1.0)
        self.assertEqual(http_feat["has_https"], 0.0)

    def test_ip_address_detection(self):
        self.assertTrue(is_ip_address("192.168.1.1"))
        self.assertTrue(is_ip_address("10.0.0.1"))
        self.assertFalse(is_ip_address("google.com"))
        self.assertFalse(is_ip_address("paypal.com"))

        ip_feat = extract_url_features("http://192.168.1.50:8080/login.php")
        self.assertEqual(ip_feat["has_ip"], 1.0)
        self.assertEqual(ip_feat["has_non_standard_port"], 1.0)

    def test_punycode_detection(self):
        puny_feat = extract_url_features("https://xn--pple-43d.com/login")
        normal_feat = extract_url_features("https://apple.com/login")
        self.assertEqual(puny_feat["has_punycode"], 1.0)
        self.assertEqual(normal_feat["has_punycode"], 0.0)

    def test_shortener_detection(self):
        short_feat = extract_url_features("https://bit.ly/3x8AbCd")
        normal_feat = extract_url_features("https://microsoft.com/docs")
        self.assertEqual(short_feat["is_shortener"], 1.0)
        self.assertEqual(normal_feat["is_shortener"], 0.0)

    def test_suspicious_keywords(self):
        phish_feat = extract_url_features("http://security-update-verify-login.com/account/password")
        self.assertGreaterEqual(phish_feat["suspicious_keywords_count"], 4.0)

    def test_entropy(self):
        low_entropy = calculate_entropy("aaaaaaa")
        high_entropy = calculate_entropy("q9$z!m8#p2_xL%v")
        self.assertLess(low_entropy, 1.0)
        self.assertGreater(high_entropy, 3.0)

    def test_domain_subdomain_extraction(self):
        reg_domain, sub, count = extract_registered_domain_and_subdomain("login.secure.paypal.co.uk")
        self.assertEqual(reg_domain, "paypal.co.uk")
        self.assertEqual(count, 2)

    def test_empty_and_invalid_inputs(self):
        feat = extract_url_features("")
        self.assertEqual(feat["url_length"], 0.0)
        self.assertEqual(feat["has_https"], 0.0)


if __name__ == "__main__":
    unittest.main()

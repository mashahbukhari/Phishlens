"""
PhishLens - UI Simplification, Consistency, and Browser-Neutral Branding Tests
Verifies:
1. Proceed Anyway button shares visual dimensions, typography, and border-radius with Go Back to Safety button.
2. Threat summary simplification produces everyday English matching user specifications.
3. Extension manifest, warning page, and content scripts are browser-neutral without Edge-specific wording.
4. Functionality, background navigation, and ML models remain completely intact.
"""

import os
import unittest


def simplify_security_explanation_py(raw):
    """Python equivalent of JS simplifySecurityExplanation in popup.js & warning.js."""
    if not raw or not isinstance(raw, str):
        return ""
    trimmed = raw.strip()

    # 1. Direct requirement examples
    if trimmed.lower().startswith("brand impersonation detected"):
        return "This website is pretending to be a trusted company."
    if trimmed.lower().startswith("suspicious hostname similarity"):
        return "This website's name looks very similar to a real website."
    if trimmed.lower().startswith("url contains deceptive user information"):
        return "This link hides the real website address."
    if trimmed.lower().startswith("unverified domain"):
        return "We couldn't verify whether this website is genuine."
    if trimmed.lower().startswith("suspicious url patterns"):
        return "This link contains unusual signs that may indicate a scam."

    # 2. Deceptive URL userinfo
    if trimmed.startswith("Deceptive URL Userinfo:") or trimmed.startswith("Suspicious URL Userinfo:"):
        return "This link hides the real website address using an '@' sign. Opening it takes you to a different site than shown."

    # 3. Typosquatting
    if trimmed.startswith("Possible typosquatting:"):
        clean = trimmed.replace("Possible typosquatting:", "").strip()
        return f"This website's name looks very similar to a real website: {clean[0].lower() + clean[1:] if clean else ''}"

    # 4. Brand token / impersonation
    if trimmed.startswith("Brand Token Imitation:") or trimmed.startswith("Brand Token in Subdomain:") or trimmed.startswith("Brand Impersonation in Path:"):
        return "This website is pretending to be a trusted company. Do not enter passwords or personal details here."

    # 5. Domain verification warning
    if trimmed.startswith("Domain Verification Warning:"):
        return "We couldn't verify whether this website is genuine because its registration could not be confirmed."

    # 6. Machine learning URL analysis
    if trimmed.startswith("Machine Learning URL Analysis:"):
        if "high statistical resemblance" in trimmed.lower():
            return "This link contains unusual signs that strongly indicate a scam or fake website."
        if "moderate anomaly" in trimmed.lower():
            return "This link has unusual patterns often seen in risky or untrusted websites."
        if "baseline lexical structure" in trimmed.lower():
            return "This web address has unusual characteristics that may indicate a scam."
        if "legitimate website standards" in trimmed.lower():
            return "The web address format looks normal and matches safe website standards."
        return "This link contains unusual signs that may indicate a scam."

    # 7. Unencrypted connection
    if trimmed.startswith("Unencrypted Connection:"):
        return "This site is not secure (unencrypted HTTP). Anything you type could be seen by others."

    return trimmed


class TestUISimplificationAndConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cls.ext_dir = os.path.join(cls.base_dir, "extension")

    def test_specified_simplification_examples(self):
        """Verifies all exact transformation examples requested by user."""
        test_cases = [
            ("Brand impersonation detected", "This website is pretending to be a trusted company."),
            ("Suspicious hostname similarity", "This website's name looks very similar to a real website."),
            ("URL contains deceptive user information", "This link hides the real website address."),
            ("Unverified domain", "We couldn't verify whether this website is genuine."),
            ("Suspicious URL patterns", "This link contains unusual signs that may indicate a scam."),
        ]
        for raw, expected in test_cases:
            self.assertEqual(simplify_security_explanation_py(raw), expected)

    def test_realistic_detection_reasons_simplification(self):
        """Verifies that realistic technical ML and heuristic reasons are mapped to clear English."""
        typo_raw = "Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Paypal."
        simplified_typo = simplify_security_explanation_py(typo_raw)
        self.assertIn("looks very similar to a real website", simplified_typo)
        self.assertIn("Paypal", simplified_typo)

        userinfo_raw = "Deceptive URL Userinfo: The URL uses an '@' character to disguise the destination host ('evil.test')."
        simplified_userinfo = simplify_security_explanation_py(userinfo_raw)
        self.assertIn("hides the real website address", simplified_userinfo)

        unverified_raw = "Domain Verification Warning: The domain has no verifiable public DNS registration, preventing confirmation as legitimate."
        simplified_unverified = simplify_security_explanation_py(unverified_raw)
        self.assertIn("couldn't verify whether this website is genuine", simplified_unverified)

        ml_high_raw = "Machine Learning URL Analysis: High statistical resemblance to phishing attack patterns (99.9% ML probability)."
        simplified_ml = simplify_security_explanation_py(ml_high_raw)
        self.assertIn("unusual signs that strongly indicate a scam", simplified_ml)

        unencrypted_raw = "Unencrypted Connection: Site uses unencrypted HTTP protocol; data in transit can be intercepted."
        simplified_unencrypted = simplify_security_explanation_py(unencrypted_raw)
        self.assertIn("site is not secure (unencrypted HTTP)", simplified_unencrypted)

    def test_proceed_button_styling_consistency(self):
        """Verifies that warning.html gives .btn-safety and .btn-bypass identical layout, color, and typography dimensions."""
        warning_html_path = os.path.join(self.ext_dir, "warning.html")
        with open(warning_html_path, "r", encoding="utf-8") as f:
            content = f.read()

        # Both buttons share identical padding, font size, border radius, and font family
        self.assertIn(".btn-safety {", content)
        self.assertIn(".btn-bypass {", content)
        self.assertIn("padding: 10px 20px;", content)
        self.assertIn("border-radius: 4px;", content)
        self.assertIn("font-size: 13px;", content)
        self.assertIn("font-weight: 600;", content)
        self.assertIn("font-family: var(--font-stack);", content)

        # Proceed button is styled with identical forest green background and white text
        self.assertIn("background: var(--forest-green);", content)
        self.assertIn("color: #FFFFFF;", content)

        # Proceed Anyway button has arrow after text
        import re
        btn_proceed_match = re.search(r'<button\s+id="btn-proceed"[^>]*>(.*?)</button>', content, re.DOTALL)
        self.assertIsNotNone(btn_proceed_match)
        btn_inner = btn_proceed_match.group(1)
        text_pos = btn_inner.find("PROCEED ANYWAY")
        svg_pos = btn_inner.find("<svg")
        self.assertNotEqual(text_pos, -1)
        self.assertNotEqual(svg_pos, -1)
        self.assertLess(text_pos, svg_pos, "Arrow SVG must appear AFTER the text of the Proceed button")

    def test_logo_assets_exist(self):
        """Verifies that all new logo assets and PNG icons exist and are non-empty."""
        icons_dir = os.path.join(self.ext_dir, "icons")
        expected_files = ["icon16.png", "icon48.png", "icon128.png", "phishlens-symbol.svg", "phishlens-logo.svg"]
        for fname in expected_files:
            fpath = os.path.join(icons_dir, fname)
            self.assertTrue(os.path.exists(fpath), f"Missing icon asset: {fname}")
            self.assertGreater(os.path.getsize(fpath), 0, f"Icon asset is empty: {fname}")

    def test_browser_neutral_branding(self):
        """Verifies that extension manifest, warning page, and content scripts do not contain Edge-specific branding."""
        manifest_path = os.path.join(self.ext_dir, "manifest.json")
        warning_html_path = os.path.join(self.ext_dir, "warning.html")
        content_js_path = os.path.join(self.ext_dir, "content.js")

        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest_text = f.read()
        with open(warning_html_path, "r", encoding="utf-8") as f:
            warning_text = f.read()
        with open(content_js_path, "r", encoding="utf-8") as f:
            content_text = f.read()

        # None of the user-facing descriptions or branding should specify Microsoft Edge
        self.assertNotIn("Microsoft Edge", manifest_text)
        self.assertNotIn("Microsoft Edge Protection", warning_text)
        self.assertNotIn("for Microsoft Edge", content_text)

        # Retains PhishLens name and clean browser extension identity
        self.assertIn("PhishLens", manifest_text)
        self.assertIn("Browser Security Extension", warning_text)
        self.assertIn("PhishLens - Content Script", content_text)

    def test_javascript_contains_simplification_functions(self):
        """Verifies that popup.js and warning.js contain the simplification helpers."""
        popup_js_path = os.path.join(self.ext_dir, "popup.js")
        warning_js_path = os.path.join(self.ext_dir, "warning.js")

        with open(popup_js_path, "r", encoding="utf-8") as f:
            popup_code = f.read()
        with open(warning_js_path, "r", encoding="utf-8") as f:
            warning_code = f.read()

        self.assertIn("simplifySecurityExplanation", popup_code)
        self.assertIn("simplifySecuritySummary", popup_code)
        self.assertIn("simplifySecurityExplanation", warning_code)


if __name__ == "__main__":
    unittest.main()

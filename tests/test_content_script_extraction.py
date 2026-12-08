"""
PhishLens - Content Script DOM Feature Extraction Audit & Resilience Tests

Verifies extension/content.js:
1. Uses safe attribute access (getAttribute / Element.prototype.getAttribute) instead of
   unsafe form.id / form.action / form.name property access that fails when child inputs
   are named 'id', 'action', or 'name' (e.g. Moodle / NUST LMS pages).
2. Resolves relative and absolute form action URLs via new URL(action, baseUri) using document.baseURI.
3. Isolates malformed forms individually so one problematic form does not abort page extraction.
4. Preserves outer try/catch fallback and never reads typed input values, passwords, or cookies.
5. Preserves all 7 expected webpage feature keys and message handlers.
"""

import os
import re
import unittest


class TestContentScriptExtraction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cls.content_js_path = os.path.join(base_dir, "extension", "content.js")
        with open(cls.content_js_path, "r", encoding="utf-8") as f:
            cls.code = f.read()

    def test_no_unsafe_form_property_access(self):
        """Must not access form.id, form.action, or form.name directly."""
        self.assertNotIn("form.id", self.code)
        self.assertNotIn("form.action", self.code)
        self.assertNotIn("form.name", self.code)

    def test_safe_attribute_helper_uses_get_attribute(self):
        """Must define getSafeAttribute using Element.prototype.getAttribute / getAttribute."""
        self.assertIn("function getSafeAttribute", self.code)
        self.assertIn("Element.prototype.getAttribute", self.code)
        self.assertIn('getSafeAttribute(form, "id")', self.code)
        self.assertIn('getSafeAttribute(form, "action")', self.code)
        self.assertIn('getSafeAttribute(form, "name")', self.code)

    def test_resolves_action_urls_with_document_base_uri(self):
        """Must resolve relative and absolute form actions against document.baseURI."""
        self.assertIn("document.baseURI", self.code)
        self.assertIn("new URL(rawAction, baseUri)", self.code)

    def test_per_form_error_isolation_and_outer_handler(self):
        """Must wrap individual form processing in try/catch and preserve outer error handler."""
        self.assertIn("forms.forEach((form) => {\n        try {", self.code)
        self.assertIn("catch (formErr)", self.code)
        self.assertIn("Error extracting page features:", self.code)

    def test_preserves_all_feature_keys_and_privacy(self):
        """Must return all 7 expected feature keys and never access sensitive input values or cookies."""
        for key in [
            "num_login_forms",
            "num_password_inputs",
            "num_external_links",
            "num_hidden_inputs",
            "page_title",
            "external_form_action_count",
            "has_suspicious_redirects",
        ]:
            self.assertIn(key, self.code, f"Missing feature key: {key}")

        # Privacy guarantees: never read cookies or input .value
        self.assertNotIn("document.cookie", self.code)
        self.assertNotRegex(self.code, r"\binput\s*\.\s*value\b")
        self.assertNotRegex(self.code, r"\bpassword\w*\s*\.\s*value\b")

    def test_message_handlers_preserved(self):
        """Must preserve EXTRACT_PAGE_FEATURES, SHOW_THREAT_BANNER, and ENRICH_TAB_DOM messaging."""
        self.assertIn('"EXTRACT_PAGE_FEATURES"', self.code)
        self.assertIn('"SHOW_THREAT_BANNER"', self.code)
        self.assertIn('"ENRICH_TAB_DOM"', self.code)


if __name__ == "__main__":
    unittest.main()

"""
PhishLens - Simplified Settings Page & Popup Separation Tests

Verifies:
1. extension/settings.html keeps Automatic Protection (with Enabled/Disabled status) and
   Backend API Service (default http://127.0.0.1:5000 + Test Connection + Save Settings).
2. Detection Sensitivity and Stateless Privacy Architecture are completely removed from settings.
3. Zero obsolete sensitivityThreshold references remain anywhere in extension/ or backend/.
4. extension/popup.html & extension/popup.js have no duplicate Automatic Protection toggle
   and display only the synchronized ACTIVE / DISABLED status indicator.
5. extension/background.js respects autoScanEnabled and saved backendUrl.
"""

import os
import unittest


class TestSettingsAndPopupSeparation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cls.ext_dir = os.path.join(cls.base_dir, "extension")
        with open(os.path.join(cls.ext_dir, "settings.html"), "r", encoding="utf-8") as f:
            cls.settings_html = f.read()
        with open(os.path.join(cls.ext_dir, "settings.js"), "r", encoding="utf-8") as f:
            cls.settings_js = f.read()
        with open(os.path.join(cls.ext_dir, "popup.html"), "r", encoding="utf-8") as f:
            cls.popup_html = f.read()
        with open(os.path.join(cls.ext_dir, "popup.js"), "r", encoding="utf-8") as f:
            cls.popup_js = f.read()
        with open(os.path.join(cls.ext_dir, "popup.css"), "r", encoding="utf-8") as f:
            cls.popup_css = f.read()
        with open(os.path.join(cls.ext_dir, "background.js"), "r", encoding="utf-8") as f:
            cls.background_js = f.read()

    def test_settings_keeps_automatic_protection_and_backend_service(self):
        """Settings page must retain Automatic Protection toggle + status and Backend API Service."""
        self.assertIn('id="chk-auto-scan"', self.settings_html)
        self.assertIn('id="auto-scan-status"', self.settings_html)
        self.assertIn("Automatic Protection", self.settings_html)
        self.assertIn("Backend API Service", self.settings_html)
        self.assertIn('id="input-backend-url"', self.settings_html)
        self.assertIn("http://127.0.0.1:5000", self.settings_html)
        self.assertIn('id="btn-test-conn"', self.settings_html)
        self.assertIn('id="btn-save"', self.settings_html)

    def test_settings_removed_sensitivity_and_privacy_sections(self):
        """Detection Sensitivity and Stateless Privacy Architecture must be removed from settings."""
        self.assertNotIn("Detection Sensitivity", self.settings_html)
        self.assertNotIn("select-sensitivity", self.settings_html)
        self.assertNotIn("Stateless Privacy Architecture", self.settings_html)
        self.assertNotIn("privacy-list", self.settings_html)
        self.assertNotIn("sensitivityThreshold", self.settings_js)
        self.assertNotIn("select-sensitivity", self.settings_js)

    def test_no_sensitivity_threshold_references_in_extension_or_backend(self):
        """Zero obsolete sensitivityThreshold references should exist in extension/ or backend/."""
        for folder in ["extension", "backend"]:
            root_path = os.path.join(self.base_dir, folder)
            for dirpath, _, filenames in os.walk(root_path):
                for fname in filenames:
                    if not fname.endswith((".js", ".html", ".css", ".json", ".py")):
                        continue
                    fpath = os.path.join(dirpath, fname)
                    with open(fpath, "r", encoding="utf-8") as fh:
                        content = fh.read()
                    self.assertNotIn(
                        "sensitivityThreshold",
                        content,
                        f"Obsolete sensitivityThreshold reference found in {fpath}",
                    )

    def test_popup_has_no_duplicate_toggle_and_shows_readonly_status(self):
        """Popup must not contain a duplicate Automatic Protection toggle and must show ACTIVE/DISABLED status."""
        self.assertNotIn("toggle-auto-protection", self.popup_html)
        self.assertNotIn("switch-toggle", self.popup_html)
        self.assertNotIn("switch-toggle", self.popup_css)
        self.assertNotIn("toggle-auto-protection", self.popup_js)
        self.assertNotIn("SET_AUTO_PROTECTION", self.popup_js)

        self.assertIn('id="auto-protection-badge"', self.popup_html)
        self.assertIn("ACTIVE", self.popup_js)
        self.assertIn("DISABLED", self.popup_js)
        self.assertIn("chrome.storage?.onChanged?.addListener", self.popup_js)

    def test_background_respects_auto_scan_and_backend_url(self):
        """background.js must read and update autoScanEnabled and backendUrl without sensitivityThreshold."""
        self.assertIn('["backendUrl", "autoScanEnabled"]', self.background_js)
        self.assertIn("cachedSettings.autoScanEnabled", self.background_js)
        self.assertIn("cachedSettings.backendUrl", self.background_js)
        self.assertNotIn("sensitivityThreshold", self.background_js)
        self.assertNotIn("SET_AUTO_PROTECTION", self.background_js)


if __name__ == "__main__":
    unittest.main()

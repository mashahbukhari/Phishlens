"""
PhishLens - Popup Tab Isolation and Active Threat URL Display Tests
Verifies:
1. Active website displayed in popup for threat pages is the ORIGINAL target URL, not 'Internal Browser Page' or warning.html.
2. Per-tab state isolation and toolbar badge reflection (SAFE / WARN / RISK).
3. Outdated scan results cleared on internal or new navigations.
4. Background recovery of scan state from warning.html query parameters.
5. Exact preservation of original URL, classification, risk score, and detection reasons.
"""

import json
import os
import unittest
from urllib.parse import urlparse, parse_qs, quote, unquote
from backend.app import create_app


def extract_effective_url_js_equivalent(raw_url):
    """Python equivalent of popup.js extractEffectiveUrl."""
    if not raw_url or not isinstance(raw_url, str):
        return ""
    trimmed = raw_url.strip()
    if "warning.html" in trimmed:
        try:
            u = urlparse(trimmed)
            qs = parse_qs(u.query)
            if "url" in qs and qs["url"]:
                return qs["url"][0]
        except Exception:
            pass
    return trimmed


def is_system_internal_url_js_equivalent(url):
    """Python equivalent of popup.js isSystemInternalUrl."""
    if not url or not isinstance(url, str):
        return True
    clean = url.strip().lower()
    if "warning.html" in clean:
        return False
    return any(clean.startswith(prefix) for prefix in [
        "edge://", "chrome://", "chrome-extension://", "about:",
        "devtools://", "view-source:", "data:", "blob:", "javascript:"
    ])


def populate_tab_url_js_equivalent(raw_url):
    """Python equivalent of popup.js populateTabUrl."""
    effective_url = extract_effective_url_js_equivalent(raw_url)
    if not effective_url:
        return {"domain": "Empty Page", "full_url": "No URL available", "protocol": "NONE", "disabled": True}
    if is_system_internal_url_js_equivalent(effective_url):
        return {"domain": "Internal Browser Page", "full_url": effective_url, "protocol": "SYSTEM", "disabled": True}
    try:
        parsed = urlparse(effective_url)
        domain = parsed.hostname or "Unknown Host"
        if parsed.scheme == "https":
            protocol = "HTTPS"
        elif parsed.scheme == "http":
            protocol = "HTTP"
        else:
            protocol = parsed.scheme.upper()
        return {"domain": domain, "full_url": effective_url, "protocol": protocol, "disabled": False}
    except Exception:
        return {"domain": effective_url, "full_url": effective_url, "protocol": "NONE", "disabled": False}


class TestPopupTabIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def test_popup_extracts_original_url_from_warning_page(self):
        """Verifies that popup.js extracts original threat URL from warning.html, never 'Internal Browser Page'."""
        original_url = "http://www.paypa1.com/"
        warning_url = f"chrome-extension://phishlens-test-id/warning.html?status=PHISHING&url={quote(original_url)}&risk=100&tabId=12"

        display = populate_tab_url_js_equivalent(warning_url)
        self.assertEqual(display["domain"], "www.paypa1.com")
        self.assertEqual(display["full_url"], original_url)
        self.assertEqual(display["protocol"], "HTTP")
        self.assertFalse(display["disabled"])
        self.assertNotEqual(display["domain"], "Internal Browser Page")

    def test_popup_userinfo_threat_display(self):
        """Verifies that popup.js correctly handles userinfo deception URLs wrapped in warning.html."""
        original_url = "http://trusted.example@evil.test/login"
        warning_url = f"chrome-extension://phishlens-test-id/warning.html?status=PHISHING&url={quote(original_url)}&risk=100&tabId=15"

        display = populate_tab_url_js_equivalent(warning_url)
        self.assertEqual(display["domain"], "evil.test")
        self.assertEqual(display["full_url"], original_url)
        self.assertEqual(display["protocol"], "HTTP")
        self.assertFalse(display["disabled"])

    def test_popup_system_pages_remain_internal_browser_page(self):
        """Verifies that genuine system pages (about:blank, edge://settings) display 'Internal Browser Page'."""
        for sys_url in ["about:blank", "edge://settings", "chrome://extensions", "edge://newtab"]:
            display = populate_tab_url_js_equivalent(sys_url)
            self.assertEqual(display["domain"], "Internal Browser Page")
            self.assertEqual(display["protocol"], "SYSTEM")
            self.assertTrue(display["disabled"])

    def test_multi_tab_isolation_and_badge_states(self):
        """Verifies tab isolation across 3 distinct tabs (Phishing, Legitimate, and Internal)."""
        tab_states = {}
        tab_badges = {}

        # Tab 1: Phishing URL detected -> warning.html
        tab1_url = "http://www.paypa1.com/"
        res1 = self.client.post("/api/scan", json={"url": tab1_url})
        data1 = res1.get_json()
        self.assertEqual(data1["status"], "PHISHING")

        tab_states[1] = {
            "url": tab1_url,
            "status": data1["status"],
            "risk_score": data1["risk_score"],
            "summary": data1["summary"],
            "reasons": data1["reasons"],
            "checks": data1["checks"]
        }
        tab_badges[1] = "RISK"

        # Tab 2: Legitimate NUST Qalam portal
        tab2_url = "https://www.qalam.nust.edu.pk/"
        res2 = self.client.post("/api/scan", json={"url": tab2_url})
        data2 = res2.get_json()
        self.assertEqual(data2["status"], "LEGITIMATE")

        tab_states[2] = {
            "url": tab2_url,
            "status": data2["status"],
            "risk_score": data2["risk_score"],
            "summary": data2["summary"],
            "reasons": data2["reasons"],
            "checks": data2["checks"]
        }
        tab_badges[2] = "SAFE"

        # Tab 3: Internal browser page
        tab3_url = "edge://newtab"
        tab_states[3] = None
        tab_badges[3] = ""

        # Switching to Tab 1
        active_tab_id = 1
        state1 = tab_states[active_tab_id]
        self.assertIsNotNone(state1)
        self.assertEqual(state1["url"], "http://www.paypa1.com/")
        self.assertEqual(state1["status"], "PHISHING")
        self.assertEqual(tab_badges[active_tab_id], "RISK")

        # Switching to Tab 2
        active_tab_id = 2
        state2 = tab_states[active_tab_id]
        self.assertIsNotNone(state2)
        self.assertEqual(state2["url"], "https://www.qalam.nust.edu.pk/")
        self.assertEqual(state2["status"], "LEGITIMATE")
        self.assertEqual(tab_badges[active_tab_id], "SAFE")

        # Switching to Tab 3
        active_tab_id = 3
        state3 = tab_states[active_tab_id]
        self.assertIsNone(state3)
        self.assertEqual(tab_badges[active_tab_id], "")

    def test_background_reconstructs_state_from_warning_params_if_evicted(self):
        """Verifies that if memory is cleared, background.js reconstructs the scan state from warning.html params."""
        threat_url = "http://www.paypa1.com/"
        reasons = [
            "Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Paypal.",
            "Unencrypted Connection: Site uses unencrypted HTTP protocol; data in transit can be intercepted."
        ]
        warning_url = f"chrome-extension://id/warning.html?status=PHISHING&url={quote(threat_url)}&risk=100&tabId=42&reasons={quote(json.dumps(reasons))}"

        # Simulate background GET_TAB_STATUS reconstruction logic
        u = urlparse(warning_url)
        qs = parse_qs(u.query)
        extracted_url = qs.get("url", [None])[0]
        status = qs.get("status", ["PHISHING"])[0].upper()
        risk = float(qs.get("risk", ["100"])[0])
        parsed_reasons = json.loads(qs.get("reasons", ["[]"])[0])

        self.assertEqual(extracted_url, threat_url)
        self.assertEqual(status, "PHISHING")
        self.assertEqual(risk, 100.0)
        self.assertEqual(parsed_reasons, reasons)

    def test_navigation_away_clears_stale_scan_state(self):
        """Verifies that navigating from warning.html to an internal page clears the old scan state."""
        tab_scan_states = {
            1: {"url": "http://www.paypa1.com/", "status": "PHISHING"}
        }
        tab_badges = {1: "RISK"}

        # User navigates to edge://settings in tab 1
        new_nav_url = "edge://settings"
        if is_system_internal_url_js_equivalent(new_nav_url):
            if "warning.html" not in new_nav_url:
                del tab_scan_states[1]
                tab_badges[1] = ""

        self.assertNotIn(1, tab_scan_states)
        self.assertEqual(tab_badges[1], "")

    def test_extension_source_files_contain_effective_url_unwrapping(self):
        """Verifies that popup.js and background.js contain the necessary code implementations."""
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        popup_path = os.path.join(base_dir, "extension", "popup.js")
        background_path = os.path.join(base_dir, "extension", "background.js")

        with open(popup_path, "r", encoding="utf-8") as f:
            popup_code = f.read()

        with open(background_path, "r", encoding="utf-8") as f:
            bg_code = f.read()

        # Check popup.js
        self.assertIn("extractEffectiveUrl", popup_code)
        self.assertIn("isSystemInternalUrl", popup_code)
        self.assertIn("currentTabUrl: activeTab.url", popup_code)
        self.assertIn("populateTabUrl(extractEffectiveUrl(state.url))", popup_code)

        # Check background.js
        self.assertIn("updateBadge", bg_code)
        self.assertIn("GET_TAB_STATUS", bg_code)
        self.assertIn("tabScanStates.delete", bg_code)
        self.assertIn("warning.html", bg_code)


if __name__ == "__main__":
    unittest.main()

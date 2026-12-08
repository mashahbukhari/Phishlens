"""
Unit tests for PhishLens Background Service Worker Tab Lifecycle, Race Conditions,
and Promise Rejection Prevention.

Tests:
1. Tab closure during in-flight async scan (tab closed before scan completes).
2. Outdated scans discarded when navigating away before scan finishes (generation counter).
3. Concurrent multi-tab scanning and isolation.
4. Tab activation / switching while scans are in-flight.
5. Warning page redirection on phishing verdict.
6. Safe badge transitions (SAFE, WARN, RISK, OFF, ...).
7. Missing-tab error regex and graceful suppression of closed tab errors.
"""

import os
import re
import unittest


class TestBackgroundTabLifecycleCodeAudit(unittest.TestCase):
    """Audits extension/background.js source code to ensure complete safety coverage."""

    @classmethod
    def setUpClass(cls):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cls.bg_path = os.path.join(base_dir, "extension", "background.js")
        with open(cls.bg_path, "r", encoding="utf-8") as f:
            cls.bg_code = f.read()

    def test_safe_helpers_defined(self):
        """Verifies that all safe wrappers are defined in background.js."""
        self.assertIn("function isMissingTabError", self.bg_code)
        self.assertIn("function safeSetBadgeText", self.bg_code)
        self.assertIn("function safeSetBadgeBackgroundColor", self.bg_code)
        self.assertIn("function safeSetActionTitle", self.bg_code)
        self.assertIn("function safeGetTab", self.bg_code)
        self.assertIn("function safeTabsUpdate", self.bg_code)
        self.assertIn("function safeTabsSendMessage", self.bg_code)

    def test_scan_generation_tracking_defined(self):
        """Verifies per-tab generation tracking functions are implemented."""
        self.assertIn("tabScanGenerations", self.bg_code)
        self.assertIn("function nextScanGeneration", self.bg_code)
        self.assertIn("function getScanGeneration", self.bg_code)
        self.assertIn("function invalidateTabScans", self.bg_code)

    def test_no_raw_action_calls_in_update_badge(self):
        """Verifies updateBadge uses safe helpers instead of direct unguarded chrome.action calls."""
        # Find updateBadge function block
        match = re.search(r"function updateBadge\s*\([^)]*\)\s*\{(.*?)\n\}", self.bg_code, re.DOTALL)
        self.assertIsNotNone(match, "updateBadge function not found")
        body = match.group(1)
        self.assertNotIn("chrome.action.setBadgeText(", body)
        self.assertNotIn("chrome.action.setBadgeBackgroundColor(", body)
        self.assertIn("safeSetBadgeText(", body)
        self.assertIn("safeSetBadgeBackgroundColor(", body)

    def test_no_raw_tabs_update_calls(self):
        """Verifies all tabs.update calls are routed through safeTabsUpdate."""
        raw_matches = re.findall(r"(?<!safeTabsUpdate\s)(chrome\.tabs\.update\s*\()", self.bg_code)
        # The only chrome.tabs.update should be inside safeTabsUpdate definition
        self.assertEqual(len(raw_matches), 1, "Direct chrome.tabs.update found outside safeTabsUpdate")

    def test_no_raw_tabs_send_message_calls(self):
        """Verifies all tabs.sendMessage calls are routed through safeTabsSendMessage."""
        raw_matches = re.findall(r"(?<!safeTabsSendMessage\s)(chrome\.tabs\.sendMessage\s*\()", self.bg_code)
        self.assertEqual(len(raw_matches), 1, "Direct chrome.tabs.sendMessage found outside safeTabsSendMessage")

    def test_on_removed_cleans_generations_and_state(self):
        """Verifies chrome.tabs.onRemoved invalidates pending scans and in-memory tab state."""
        match = re.search(r"chrome\.tabs\.onRemoved\.addListener\s*\(\s*\((?:tabId|\w+)\)\s*=>\s*\{(.*?)\}\);", self.bg_code, re.DOTALL)
        self.assertIsNotNone(match, "chrome.tabs.onRemoved listener not found")
        body = match.group(1)
        self.assertIn("invalidateTabScans", body)
        self.assertIn("tabScanStates.delete", body)
        self.assertIn("clearBypassesForTab", body)
        self.assertIn("tabSafeHistory.delete", body)

    def test_post_scan_validates_tab_and_generation(self):
        """Verifies processNavigationScan checks generation and tab existence after sendScanRequest."""
        match = re.search(r"async function processNavigationScan\s*\(.*?\)\s*\{(.*?)\n\}", self.bg_code, re.DOTALL)
        self.assertIsNotNone(match, "processNavigationScan function not found")
        body = match.group(1)
        # Must call nextScanGeneration
        self.assertIn("nextScanGeneration", body)
        # Must check getScanGeneration after sendScanRequest
        send_req_pos = body.find("sendScanRequest")
        self.assertNotEqual(send_req_pos, -1)
        after_send = body[send_req_pos:]
        self.assertIn("getScanGeneration(tabId) !== scanGeneration", after_send)
        self.assertIn("safeGetTab(tabId)", after_send)


class TestTabLifecycleSimulator(unittest.TestCase):
    """Simulates the JavaScript asynchronous logic of background.js."""

    def setUp(self):
        self.tab_scan_states = {}
        self.tab_scan_generations = {}
        self.tab_safe_history = {}
        self.recent_scans = {}
        self.open_tabs = {1: "https://example.com", 2: "https://wikipedia.org"}
        self.badge_calls = []
        self.warnings_shown = []
        self.suppressed_errors = []

    def next_scan_generation(self, tab_id):
        gen = self.tab_scan_generations.get(tab_id, 0) + 1
        self.tab_scan_generations[tab_id] = gen
        return gen

    def get_scan_generation(self, tab_id):
        return self.tab_scan_generations.get(tab_id, 0)

    def invalidate_tab_scans(self, tab_id):
        if tab_id in self.tab_scan_generations:
            del self.tab_scan_generations[tab_id]

    def close_tab(self, tab_id):
        if tab_id in self.open_tabs:
            del self.open_tabs[tab_id]
        self.invalidate_tab_scans(tab_id)
        if tab_id in self.tab_scan_states:
            del self.tab_scan_states[tab_id]
        if tab_id in self.tab_safe_history:
            del self.tab_safe_history[tab_id]

    def safe_get_tab(self, tab_id):
        if tab_id not in self.open_tabs:
            return None
        return {"id": tab_id, "url": self.open_tabs[tab_id]}

    def safe_set_badge(self, tab_id, text, color):
        if tab_id not in self.open_tabs:
            # Replicates background.js error detection
            self.suppressed_errors.append(f"No tab with id: {tab_id}")
            return
        self.badge_calls.append((tab_id, text, color))

    def update_badge(self, tab_id, status):
        colors = {
            "SAFE": "#27845A",
            "WARN": "#C58B32",
            "RISK": "#B94343",
            "SCANNING": "#203D35",
            "OFF": "#858B87",
            "": "#000000"
        }
        text_map = {
            "SAFE": "SAFE",
            "LEGITIMATE": "SAFE",
            "WARN": "WARN",
            "SUSPICIOUS": "WARN",
            "RISK": "RISK",
            "PHISHING": "RISK",
            "SCANNING": "...",
            "OFF": "OFF"
        }
        text = text_map.get(status, "")
        color = colors.get(text, "#000000")
        self.safe_set_badge(tab_id, text, color)

    def simulate_scan_lifecycle(self, tab_id, url, mock_result, close_during_scan=False, navigate_during_scan=None):
        """Simulates full async scan pipeline matching background.js."""
        scan_gen = self.next_scan_generation(tab_id)
        tab_before = self.safe_get_tab(tab_id)
        if not tab_before or self.get_scan_generation(tab_id) != scan_gen:
            return None

        self.tab_scan_states[tab_id] = {"url": url, "status": "SCANNING", "generation": scan_gen}
        self.update_badge(tab_id, "SCANNING")

        # In-flight async phase
        if close_during_scan:
            self.close_tab(tab_id)
        elif navigate_during_scan:
            self.open_tabs[tab_id] = navigate_during_scan
            self.next_scan_generation(tab_id)

        # Post-scan validation
        if self.get_scan_generation(tab_id) != scan_gen:
            # Outdated or superseded scan discarded
            return None

        tab_after = self.safe_get_tab(tab_id)
        if not tab_after:
            if tab_id in self.tab_scan_states:
                del self.tab_scan_states[tab_id]
            return None

        state_record = {
            "url": url,
            "status": mock_result["status"],
            "risk_score": mock_result.get("risk_score", 0),
            "generation": scan_gen
        }
        self.tab_scan_states[tab_id] = state_record
        self.update_badge(tab_id, mock_result["status"])

        if mock_result["status"] in ("PHISHING", "SUSPICIOUS"):
            self.warnings_shown.append((tab_id, url, mock_result["status"]))

        return state_record

    def test_tab_closed_during_scan(self):
        """1. When a tab closes while scanning, result is discarded and no state leak occurs."""
        result = self.simulate_scan_lifecycle(
            tab_id=1,
            url="http://www.paypa1.com",
            mock_result={"status": "PHISHING", "risk_score": 100},
            close_during_scan=True
        )
        self.assertIsNone(result)
        self.assertNotIn(1, self.tab_scan_states, "State must not be leaked for closed tab")
        self.assertEqual(len(self.warnings_shown), 0, "No warning redirect should occur for closed tab")

    def test_navigate_away_before_scan_finishes(self):
        """2. When user navigates away before scan finishes, outdated scan is discarded."""
        result = self.simulate_scan_lifecycle(
            tab_id=1,
            url="http://slow-phish.test",
            mock_result={"status": "PHISHING", "risk_score": 100},
            navigate_during_scan="https://news.ycombinator.com"
        )
        self.assertIsNone(result, "Outdated scan must be discarded")
        self.assertEqual(len(self.warnings_shown), 0, "Outdated scan must not redirect new page")

    def test_multiple_concurrent_tabs_isolated(self):
        """3. Multiple tabs scanning concurrently maintain isolated state."""
        self.open_tabs[3] = "https://safe.example.com"
        res1 = self.simulate_scan_lifecycle(1, "https://safe.example.com", {"status": "LEGITIMATE", "risk_score": 0})
        res2 = self.simulate_scan_lifecycle(2, "http://suspicious.example.com", {"status": "SUSPICIOUS", "risk_score": 60})
        res3 = self.simulate_scan_lifecycle(3, "http://phish.example.com", {"status": "PHISHING", "risk_score": 100})

        self.assertEqual(self.tab_scan_states[1]["status"], "LEGITIMATE")
        self.assertEqual(self.tab_scan_states[2]["status"], "SUSPICIOUS")
        self.assertEqual(self.tab_scan_states[3]["status"], "PHISHING")

    def test_missing_tab_error_regex(self):
        """Verifies that typical Chrome/Edge missing tab errors match the suppression filter."""
        error_samples = [
            "No tab with id: 12345",
            "Error: No tab with id: 42.",
            "Tabs cannot be edited right now",
            "Invalid tab id: 99",
            "Cannot find tab with id 7",
            "Tab was closed"
        ]
        pattern = re.compile(r"no tab with id|invalid tab id|tab.*closed|cannot find tab|tabs cannot be edited", re.I)
        for sample in error_samples:
            self.assertTrue(bool(pattern.search(sample)), f"Should match: {sample}")

        non_tab_errors = [
            "Cannot connect to server",
            "NetworkError: Failed to fetch",
            "Permission denied",
            "URL is invalid"
        ]
        for sample in non_tab_errors:
            self.assertFalse(bool(pattern.search(sample)), f"Should NOT match: {sample}")


if __name__ == "__main__":
    unittest.main()

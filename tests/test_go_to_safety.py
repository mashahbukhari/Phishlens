"""
PhishLens - Comprehensive Test Suite for 'Go Back to Safety' and 'Proceed Anyway' Redirect Behavior.

Requirements tested:
1. Open suspicious website from Google search results -> Go Back to Safety restores exact Google search results.
2. Repeat with another search engine (Bing / DuckDuckGo) or regular website -> restores that exact page.
3. Open suspicious link in a NEW tab from search results -> Go Back to Safety returns focus to the
   original search-results tab without closing it, and closes only the warning tab.
4. Go Back to Safety when no previous page exists -> falls back to internal safe.html (never Google/Bing).
5. Proceed Anyway on paypa1.com -> passes exact original URL (http://www.paypa1.com/) to tabs.update().
6. Cross-domain redirect after Proceed Anyway -> old bypass revoked, new destination inspected separately
   (legitimate redirect marked LEGITIMATE with redirect context; malicious redirect triggers a new warning).
7. Extension source code contains zero hardcoded Google/Bing fallback redirects.
"""

import pathlib
import unittest
from urllib.parse import urlparse, parse_qs
from backend.app import create_app
from tests.test_edge_extension import EdgeBackgroundWorkerMock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestGoBackToSafety(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self):
        self.worker = EdgeBackgroundWorkerMock(self.client)

    def test_scenario_1_google_search_results_restored(self):
        """
        Scenario 1: User clicks a suspicious link from Google search results in the same tab.
        Go Back to Safety must restore those exact Google search results.
        """
        tab_id = 801
        google_results = "https://www.google.com/search?q=paypal+login"
        suspicious_url = "http://www.paypa1.com/"

        legit = self.worker.process_navigation_scan(tab_id, google_results, "nav_before")
        self.assertEqual(legit["status"], "LEGITIMATE")

        threat = self.worker.process_navigation_scan(tab_id, suspicious_url, "nav_before")
        self.assertEqual(threat["status"], "PHISHING")

        warning_url = self.worker.navigated_tabs[tab_id]
        params = parse_qs(urlparse(warning_url).query)
        self.assertEqual(params["prev"][0], google_results)

        response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": suspicious_url,
            "prevUrl": google_results
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        self.assertEqual(self.worker.navigated_tabs[tab_id], google_results)
        self.assertNotIn(tab_id, self.worker.closed_tabs)

    def test_scenario_2_bing_and_duckduckgo_search_results_restored(self):
        """
        Scenario 2: Search-engine-agnostic behavior with Bing and DuckDuckGo search results.
        """
        for tab_id, search_url in [
            (802, "https://www.bing.com/search?q=paypal"),
            (803, "https://duckduckgo.com/?q=qalam+portal"),
        ]:
            suspicious_url = "http://www.qa1am.com/"
            self.worker.process_navigation_scan(tab_id, search_url, "nav_before")
            threat = self.worker.process_navigation_scan(tab_id, suspicious_url, "nav_before")
            self.assertEqual(threat["status"], "SUSPICIOUS")

            response = self.worker.handle_message({
                "action": "GO_TO_SAFETY",
                "tabId": tab_id,
                "suspiciousUrl": suspicious_url,
                "prevUrl": search_url
            }, sender_tab_id=tab_id)

            self.assertTrue(response["success"])
            self.assertEqual(self.worker.navigated_tabs[tab_id], search_url)
            self.assertNotEqual(self.worker.navigated_tabs[tab_id], "https://www.google.com/")

    def test_scenario_2b_new_tab_from_search_results_preserves_opener_tab(self):
        """
        Opening a suspicious link in a NEW tab from search results (openerTabId):
        Go Back to Safety switches focus back to the original search results tab without closing it,
        and closes only the newly spawned warning tab.
        """
        search_tab_id = 804
        new_tab_id = 805
        bing_results = "https://www.bing.com/search?q=paypal+support"
        suspicious_url = "http://www.paypa1.com/"

        # Original search results tab
        self.worker.process_navigation_scan(search_tab_id, bing_results, "nav_before")
        # User middle-clicks / target="_blank" opens suspicious URL in new tab
        self.worker.open_tab_from_opener(new_tab_id, search_tab_id)
        threat = self.worker.process_navigation_scan(new_tab_id, suspicious_url, "nav_before")
        self.assertEqual(threat["status"], "PHISHING")

        # Click Go Back to Safety in the new warning tab
        response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": new_tab_id,
            "suspiciousUrl": suspicious_url
        }, sender_tab_id=new_tab_id)

        self.assertTrue(response["success"])
        self.assertTrue(response.get("switchedToOpener"))
        self.assertEqual(response["destination"], bing_results)
        # Original search-results tab is active and NOT closed
        self.assertEqual(self.worker.active_tab_id, search_tab_id)
        self.assertNotIn(search_tab_id, self.worker.closed_tabs)
        self.assertEqual(self.worker.navigated_tabs[search_tab_id], bing_results)
        # Only the newly spawned warning tab was closed
        self.assertIn(new_tab_id, self.worker.closed_tabs)

    def test_scenario_3_no_previous_page_uses_internal_safe_page_not_google(self):
        """
        Scenario 3: Opening a suspicious URL directly in a blank tab (no previous page).
        Must fall back to PhishLens's internal safe.html (NOT Google, Bing, or suspicious URL).
        """
        tab_id = 806
        suspicious_url = "http://www.paypa1.com/"

        scan_res = self.worker.process_navigation_scan(tab_id, suspicious_url, "nav_before")
        self.assertEqual(scan_res["status"], "PHISHING")

        warning_url = self.worker.navigated_tabs[tab_id]
        params = parse_qs(urlparse(warning_url).query)
        self.assertNotIn("prev", params)

        response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": suspicious_url
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        destination = self.worker.navigated_tabs[tab_id]
        self.assertEqual(destination, EdgeBackgroundWorkerMock.SAFE_FALLBACK_URL)
        self.assertNotIn("google.com", destination)
        self.assertNotIn("bing.com", destination)
        self.assertNotEqual(destination, suspicious_url)

    def test_scenario_3b_previous_page_about_blank_uses_internal_safe_page(self):
        """
        Scenario 3 variation: Prior page was about:blank -> falls back to internal safe.html.
        """
        tab_id = 807
        suspicious_url = "http://www.qa1am.com/"

        self.worker.record_safe_navigation(tab_id, "about:blank")
        self.worker.process_navigation_scan(tab_id, suspicious_url, "nav_before")

        response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": suspicious_url,
            "prevUrl": "about:blank"
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        destination = self.worker.navigated_tabs[tab_id]
        self.assertEqual(destination, EdgeBackgroundWorkerMock.SAFE_FALLBACK_URL)
        self.assertNotIn("google.com", destination)

    def test_chain_of_safe_pages_restores_immediate_previous(self):
        """
        Page 1 -> Page 2 -> Suspicious Page -> Go Back to Safety returns to Page 2.
        """
        tab_id = 808
        page_1 = "https://www.wikipedia.org/"
        page_2 = "https://news.ycombinator.com/"
        suspicious_url = "http://www.qa1am.com/"

        self.worker.process_navigation_scan(tab_id, page_1, "nav_before")
        self.worker.process_navigation_scan(tab_id, page_2, "nav_before")
        self.worker.process_navigation_scan(tab_id, suspicious_url, "nav_before")

        response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": suspicious_url
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        self.assertEqual(self.worker.navigated_tabs[tab_id], page_2)

    def test_never_navigates_back_to_chained_threat(self):
        """
        Even if two threats occurred in sequence, Go Back to Safety never navigates to either threat.
        """
        tab_id = 809
        threat_1 = "http://www.paypa1.com/"
        threat_2 = "http://www.qa1am.com/"

        self.worker.process_navigation_scan(tab_id, threat_1, "nav_before")
        self.worker.process_navigation_scan(tab_id, threat_2, "nav_before")

        response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": threat_2
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        destination = self.worker.navigated_tabs[tab_id]
        self.assertEqual(destination, EdgeBackgroundWorkerMock.SAFE_FALLBACK_URL)
        self.assertNotEqual(destination, threat_1)
        self.assertNotEqual(destination, threat_2)

    def test_scenario_4_proceed_anyway_paypa1_exact_url_and_redirect_inspection(self):
        """
        Scenario 4 & 5:
        - Proceed Anyway on http://www.paypa1.com/ passes the exact original URL to tabs.update().
        - When paypa1.com responds with an HTTP 301 redirect to https://www.paypal.com/,
          PhishLens revokes the paypa1.com bypass and inspects https://www.paypal.com/ separately.
        """
        tab_id = 810
        original_url = "http://www.paypa1.com/"
        redirected_url = "https://www.paypal.com/"

        scan_1 = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_1["status"], "PHISHING")

        # User clicks Proceed Anyway
        proceed_resp = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": original_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)
        self.assertTrue(proceed_resp["success"])
        # Exact original URL is passed; PhishLens NEVER replaces it with paypal.com
        self.assertEqual(proceed_resp["url"], original_url)
        self.assertEqual(self.worker.navigated_tabs[tab_id], original_url)
        self.assertTrue(self.worker.has_temporary_bypass(tab_id, original_url))

        # Browser follows server-side HTTP 301 redirect from paypa1.com -> https://www.paypal.com/
        redirect_scan = self.worker.process_navigation_scan(tab_id, redirected_url, "nav_committed")
        # Must NOT be silently bypassed; must actually inspect the new destination!
        self.assertFalse(redirect_scan.get("bypassed", False))
        self.assertEqual(redirect_scan["status"], "LEGITIMATE")
        self.assertEqual(redirect_scan["redirectedFromHost"], "www.paypa1.com")
        self.assertEqual(redirect_scan["actualDestinationHost"], "www.paypal.com")
        # Old bypass for paypa1.com was revoked upon cross-domain redirect
        self.assertFalse(self.worker.has_temporary_bypass(tab_id, original_url))

    def test_scenario_5_proceed_anyway_malicious_cross_domain_redirect_warns_again(self):
        """
        Scenario 5 (malicious redirect):
        If a user clicks Proceed Anyway on suspicious Site A, and Site A redirects to another
        suspicious/phishing Site B, PhishLens MUST inspect Site B and show a NEW warning page
        displaying the redirect origin and Site B's actual destination domain.
        """
        tab_id = 811
        site_a = "http://www.qa1am.com/"
        site_b = "http://www.paypa1.com/"

        # Site A flagged as SUSPICIOUS
        scan_a = self.worker.process_navigation_scan(tab_id, site_a, "nav_before")
        self.assertEqual(scan_a["status"], "SUSPICIOUS")

        # User clicks Proceed Anyway on Site A
        proceed_resp = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": site_a,
            "tabId": tab_id
        }, sender_tab_id=tab_id)
        self.assertTrue(proceed_resp["success"])
        self.assertEqual(self.worker.navigated_tabs[tab_id], site_a)

        # Site A redirects browser to Site B (another phishing domain!)
        scan_b = self.worker.process_navigation_scan(tab_id, site_b, "nav_committed")
        self.assertFalse(scan_b.get("bypassed", False))
        self.assertEqual(scan_b["status"], "PHISHING")
        self.assertEqual(scan_b["redirectedFromHost"], "www.qa1am.com")
        self.assertEqual(scan_b["actualDestinationHost"], "www.paypa1.com")

        # Tab MUST be redirected to a fresh warning page for Site B with redirectedFrom parameter
        warning_url = self.worker.navigated_tabs[tab_id]
        self.assertTrue(warning_url.startswith("chrome-extension://phishlens-id/warning.html"))
        params = parse_qs(urlparse(warning_url).query)
        self.assertEqual(params["url"][0], site_b)
        self.assertEqual(params["status"][0], "PHISHING")
        self.assertEqual(params["redirectedFrom"][0], "www.qa1am.com")

    def test_extension_source_has_no_hardcoded_search_engine_fallback(self):
        """
        Verify extension/background.js, warning.js, and content.js never hardcode
        https://www.google.com/ or Bing as a Go Back to Safety fallback.
        """
        for filename in ("background.js", "warning.js", "content.js"):
            content = (REPO_ROOT / "extension" / filename).read_text(encoding="utf-8")
            self.assertNotIn("https://www.google.com/", content, f"Hardcoded Google fallback found in {filename}")
            self.assertNotIn("https://www.bing.com/", content, f"Hardcoded Bing fallback found in {filename}")
            self.assertIn("safe.html", content, f"Expected internal safe.html fallback in {filename}")

        manifest = (REPO_ROOT / "extension" / "manifest.json").read_text(encoding="utf-8")
        self.assertIn("safe.html", manifest)
        self.assertTrue((REPO_ROOT / "extension" / "safe.html").exists())


if __name__ == "__main__":
    unittest.main()

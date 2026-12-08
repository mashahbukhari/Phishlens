"""
PhishLens - Targeted Test Suite for Proceed Anyway Navigation Fidelity.
Verifies that:
1. The exact original URL (scheme, host, port, path, query string, fragment) is preserved at every step.
2. The destination URL is NEVER substituted with a legitimate brand website (e.g. paypal.com).
3. The temporary bypass is registered against the exact original destination.
4. Multi-tab isolation ensures temporary bypasses are strictly scoped to the originating tab.
"""

import unittest
from urllib.parse import urlparse, parse_qs
from backend.app import create_app
from tests.test_edge_extension import EdgeBackgroundWorkerMock


class TestProceedNavigationFidelity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self):
        self.worker = EdgeBackgroundWorkerMock(self.client)

    def test_paypa1_exact_destination_fidelity(self):
        tab_id = 501
        original_url = "http://www.paypa1.com/"

        # 1. Navigation intercepted by background worker
        scan_result = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")

        # 2. Captured URL in warning query parameter
        warning_url = self.worker.navigated_tabs[tab_id]
        params = parse_qs(urlparse(warning_url).query)
        stored_warning_url = params["url"][0]

        # Verify that URL stored in warning page matches the original URL exactly
        self.assertEqual(stored_warning_url, original_url)
        self.assertNotEqual(stored_warning_url, "https://www.paypal.com/")

        # 3. Simulate Proceed Anyway click from warning page
        proceed_response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": stored_warning_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)

        self.assertTrue(proceed_response["success"])
        # Verify that URL received by background worker is the original URL
        self.assertEqual(proceed_response["url"], original_url)

        # 4. Verify URL passed to tabs.update()
        final_destination = self.worker.navigated_tabs[tab_id]
        self.assertEqual(final_destination, original_url)
        self.assertNotEqual(final_destination, "https://www.paypal.com/")
        self.assertNotIn("paypal.com", final_destination)

        # 5. Verify bypass prevents warning loop on subsequent navigation event
        subsequent_scan = self.worker.process_navigation_scan(tab_id, original_url, "nav_committed")
        self.assertTrue(subsequent_scan.get("bypassed"))
        self.assertEqual(self.worker.navigated_tabs[tab_id], original_url)

    def test_synthetic_url_with_port_path_query_fragment(self):
        tab_id = 502
        synthetic_url = "http://www.qa1am.com:8080/portal/auth?action=login&ref=security_chk#anchor-token"

        # 1. Interception
        scan_result = self.worker.process_navigation_scan(tab_id, synthetic_url, "nav_before")
        self.assertIn(scan_result["status"], ("PHISHING", "SUSPICIOUS"))

        # 2. Check warning URL preservation
        warning_url = self.worker.navigated_tabs[tab_id]
        params = parse_qs(urlparse(warning_url).query)
        stored_warning_url = params["url"][0]
        self.assertEqual(stored_warning_url, synthetic_url)

        # 3. Proceed Anyway message
        proceed_response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": stored_warning_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)
        self.assertTrue(proceed_response["success"])

        # 4. Destination verification
        final_destination = self.worker.navigated_tabs[tab_id]
        self.assertEqual(final_destination, synthetic_url)

        parsed_final = urlparse(final_destination)
        self.assertEqual(parsed_final.scheme, "http")
        self.assertEqual(parsed_final.netloc, "www.qa1am.com:8080")
        self.assertEqual(parsed_final.port, 8080)
        self.assertEqual(parsed_final.path, "/portal/auth")
        self.assertEqual(parsed_final.query, "action=login&ref=security_chk")
        self.assertEqual(parsed_final.fragment, "anchor-token")

    def test_multi_tab_isolation_on_proceed(self):
        tab_a = 601
        tab_b = 602
        target_url = "http://www.paypa1.com/"

        # Tab A intercepts and bypasses
        self.worker.process_navigation_scan(tab_a, target_url, "nav_before")
        self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": target_url,
            "tabId": tab_a
        }, sender_tab_id=tab_a)

        # Tab A has bypass active
        self.assertTrue(self.worker.has_temporary_bypass(tab_a, target_url))

        # Tab B visits the same URL -> Must NOT be bypassed
        self.assertFalse(self.worker.has_temporary_bypass(tab_b, target_url))
        scan_tab_b = self.worker.process_navigation_scan(tab_b, target_url, "nav_before")
        self.assertEqual(scan_tab_b["status"], "PHISHING")
        # Tab B is navigated to warning page, not bypassed
        self.assertTrue(self.worker.navigated_tabs[tab_b].startswith("chrome-extension://phishlens-id/warning.html"))

    def test_tabs_update_exact_parameter_regression_paypa1(self):
        """
        Regression Test: Assert exact destination passed to chrome.tabs.update().
        Verifies:
        - Target destination is strictly 'http://www.paypa1.com/'.
        - Destination is NEVER 'https://www.paypal.com/' or any canonical brand domain.
        - Brand detection metadata (targeted_brand='paypal') does NOT contaminate the destination.
        """
        tab_id = 701
        original_url = "http://www.paypa1.com/"

        # Run detection to ensure brand detection identified 'paypal'
        scan_result = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")
        self.assertEqual(scan_result["heuristic_detection"]["targeted_brand"], "paypal")

        # Simulate Proceed Anyway message from warning page
        response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": original_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        tabs_update_destination = self.worker.navigated_tabs[tab_id]

        # Explicit Regression Assertions
        self.assertEqual(tabs_update_destination, "http://www.paypa1.com/")
        self.assertNotEqual(tabs_update_destination, "https://www.paypal.com/")
        self.assertNotEqual(tabs_update_destination, "http://www.paypal.com/")
        self.assertNotEqual(tabs_update_destination, "https://paypal.com/")
        self.assertNotEqual(tabs_update_destination, "http://paypal.com/")
        self.assertNotIn("paypal.com", tabs_update_destination)
        self.assertIn("paypa1.com", tabs_update_destination)

    def test_tabs_update_exact_parameter_regression_qa1am(self):
        """
        Regression Test: Assert qa1am.com is never canonicalized or replaced with qalam.com.
        """
        tab_id = 702
        original_url = "http://www.qa1am.com/"

        scan_result = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertEqual(scan_result["heuristic_detection"]["targeted_brand"], "qalam")

        response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": original_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        tabs_update_destination = self.worker.navigated_tabs[tab_id]

        self.assertEqual(tabs_update_destination, "http://www.qa1am.com/")
        self.assertNotEqual(tabs_update_destination, "https://www.qalam.com/")
        self.assertNotEqual(tabs_update_destination, "https://www.qalam.nust.edu.pk/")
        self.assertNotIn("qalam.com", tabs_update_destination)
        self.assertIn("qa1am.com", tabs_update_destination)

    def test_tabs_update_exact_parameter_regression_userinfo(self):
        """
        Regression Test D: Assert userinfo '@' URL destination is preserved with 100% fidelity.
        """
        tab_id = 703
        original_url = "http://trusted.example@evil.test/login"

        scan_result = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")

        response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": original_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        tabs_update_destination = self.worker.navigated_tabs[tab_id]

        self.assertEqual(tabs_update_destination, original_url)
        parsed = urlparse(tabs_update_destination)
        self.assertEqual(parsed.username, "trusted.example")
        self.assertEqual(parsed.hostname, "evil.test")
        self.assertEqual(parsed.path, "/login")

    def test_tabs_update_exact_parameter_regression_g00gle(self):
        """
        Regression Test C: Assert g00gle.com is never canonicalized or replaced with google.com.
        """
        tab_id = 704
        original_url = "http://g00gle.com"

        scan_result = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertEqual(scan_result["heuristic_detection"]["targeted_brand"], "google")

        response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": original_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        tabs_update_destination = self.worker.navigated_tabs[tab_id]

        self.assertEqual(tabs_update_destination, "http://g00gle.com")
        self.assertNotEqual(tabs_update_destination, "https://www.google.com/")
        self.assertNotEqual(tabs_update_destination, "https://google.com/")
        self.assertNotEqual(tabs_update_destination, "http://www.google.com/")
        self.assertNotIn("google.com", tabs_update_destination)
        self.assertIn("g00gle.com", tabs_update_destination)

    def test_tabs_update_exact_parameter_regression_paypa1_no_slash(self):
        """
        Regression Test A: http://www.paypa1.com without trailing slash.
        """
        tab_id = 705
        original_url = "http://www.paypa1.com"

        scan_result = self.worker.process_navigation_scan(tab_id, original_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")

        response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": original_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)

        self.assertTrue(response["success"])
        tabs_update_destination = self.worker.navigated_tabs[tab_id]

        self.assertEqual(tabs_update_destination, "http://www.paypa1.com")
        self.assertNotEqual(tabs_update_destination, "https://www.paypal.com/")
        self.assertNotIn("paypal.com", tabs_update_destination)


if __name__ == "__main__":
    unittest.main()

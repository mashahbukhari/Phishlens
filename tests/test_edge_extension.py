"""
PhishLens - Comprehensive Edge Extension and ML Test Runner
Simulates Edge browser extension runtime, Manifest V3 message passing,
warning page controller, temporary bypass lifecycle, and ML scan verdicts.
"""

import json
import time
import unittest
from urllib.parse import urlparse, parse_qs, quote
from backend.app import create_app


class EdgeBackgroundWorkerMock:
    """Accurate emulation of background.js event listeners and state management."""
    SAFE_FALLBACK_URL = "chrome-extension://phishlens-id/safe.html"

    def __init__(self, app_client):
        self.client = app_client
        self.temporary_bypasses = {}
        self.tab_bypass_origins = {}
        self.tab_scan_states = {}
        self.navigated_tabs = {}
        self.closed_tabs = set()
        self.active_tab_id = None
        self.badge_states = {}
        self.tab_safe_history = {}
        self.tab_opener_map = {}
        self.tab_flagged_urls = {}

    def _get_hostname(self, raw_url):
        try:
            return (urlparse(raw_url).hostname or "").lower()
        except Exception:
            return ""

    def mark_url_flagged(self, tab_id, url):
        if not tab_id or not url:
            return
        flagged = self.tab_flagged_urls.setdefault(tab_id, set())
        key = self.get_normalized_url_key(url)
        flagged.add(key)
        if tab_id in self.tab_safe_history:
            self.tab_safe_history[tab_id] = [
                u for u in self.tab_safe_history[tab_id]
                if self.get_normalized_url_key(u) != key
            ]

    def is_url_flagged(self, tab_id, url):
        if not tab_id or not url:
            return False
        return self.get_normalized_url_key(url) in self.tab_flagged_urls.get(tab_id, set())

    def open_tab_from_opener(self, new_tab_id, opener_tab_id):
        if new_tab_id and opener_tab_id and new_tab_id != opener_tab_id:
            self.tab_opener_map[new_tab_id] = opener_tab_id
            self.active_tab_id = new_tab_id

    def record_safe_navigation(self, tab_id, url):
        if not tab_id or not url or self.is_url_flagged(tab_id, url):
            return
        if url == "about:blank" or url.startswith("about:"):
            return
        if not (url.startswith("http://") or url.startswith("https://")):
            return
        history = self.tab_safe_history.setdefault(tab_id, [])
        if not history or history[-1] != url:
            history.append(url)
            if len(history) > 20:
                history.pop(0)

    def get_valid_previous_safe_url(self, tab_id, suspicious_url=None):
        history = self.tab_safe_history.get(tab_id, [])
        for candidate in reversed(history):
            if candidate and candidate != "about:blank" and not candidate.startswith("about:"):
                if candidate.startswith("http://") or candidate.startswith("https://"):
                    if not self.is_url_flagged(tab_id, candidate):
                        if not suspicious_url or candidate.lower() != suspicious_url.lower():
                            return candidate
        return None

    def get_normalized_url_key(self, raw_url):
        try:
            u = urlparse(raw_url)
            host = u.netloc.lower()
            pathname = u.path or "/"
            if len(pathname) > 1 and pathname.endswith("/"):
                pathname = pathname.rstrip("/")
            query = f"?{u.query}" if u.query else ""
            return f"{u.scheme}://{host}{pathname}{query}"
        except Exception:
            return (raw_url or "").strip().lower()

    def add_temporary_bypass(self, tab_id, url, duration_seconds=180):
        if not tab_id or not url:
            return
        expiry = time.time() + duration_seconds
        key = f"{tab_id}:{self.get_normalized_url_key(url)}"
        self.temporary_bypasses[key] = expiry
        try:
            u = urlparse(url)
            host_key = f"{tab_id}:host:{u.netloc.lower()}"
            self.temporary_bypasses[host_key] = expiry
            self.tab_bypass_origins[tab_id] = {
                "originalUrl": url,
                "originalHost": (u.hostname or "").lower(),
                "expiresAt": expiry,
            }
        except Exception:
            pass

    def consume_cross_domain_redirect_from_bypass(self, tab_id, new_url):
        origin = self.tab_bypass_origins.get(tab_id)
        if not origin:
            return None
        if time.time() > origin["expiresAt"]:
            del self.tab_bypass_origins[tab_id]
            return None
        new_host = self._get_hostname(new_url)
        orig_host = origin["originalHost"]
        if not new_host or not orig_host:
            return None
        if new_host.removeprefix("www.") == orig_host.removeprefix("www."):
            return None
        self.clear_bypasses_for_tab(tab_id)
        return {
            "redirectedFrom": origin["originalUrl"],
            "redirectedFromHost": orig_host,
            "actualDestinationHost": new_host,
        }

    def has_temporary_bypass(self, tab_id, url):
        if not tab_id or not url:
            return False
        now = time.time()
        key = f"{tab_id}:{self.get_normalized_url_key(url)}"
        expiry = self.temporary_bypasses.get(key)
        if expiry and now <= expiry:
            return True

        try:
            u = urlparse(url)
            host_key = f"{tab_id}:host:{u.netloc.lower()}"
            host_expiry = self.temporary_bypasses.get(host_key)
            if host_expiry and now <= host_expiry:
                return True
        except Exception:
            pass
        return False

    def clear_bypasses_for_tab(self, tab_id):
        prefix = f"{tab_id}:"
        to_del = [k for k in self.temporary_bypasses if k.startswith(prefix)]
        for k in to_del:
            del self.temporary_bypasses[k]
        self.tab_bypass_origins.pop(tab_id, None)

    def process_navigation_scan(self, tab_id, raw_url, source="auto"):
        redirect_ctx = self.consume_cross_domain_redirect_from_bypass(tab_id, raw_url)
        if redirect_ctx:
            source = "redirect_committed"

        if source != "redirect_committed" and self.has_temporary_bypass(tab_id, raw_url):
            self.badge_states[tab_id] = "SAFE"
            return {
                "url": raw_url,
                "status": "BYPASSED",
                "risk_score": 0,
                "summary": "User authorized temporary access.",
                "reasons": ["Temporary bypass authorized by user."],
                "bypassed": True
            }

        # Run scan via Flask app client
        res = self.client.post("/api/scan", json={"url": raw_url})
        if res.status_code != 200:
            return {"status": "ERROR", "error": "Scan failed"}

        data = res.get_json()
        data["redirectedFrom"] = redirect_ctx["redirectedFrom"] if redirect_ctx else None
        data["redirectedFromHost"] = redirect_ctx["redirectedFromHost"] if redirect_ctx else None
        data["actualDestinationHost"] = redirect_ctx["actualDestinationHost"] if redirect_ctx else self._get_hostname(raw_url)
        self.tab_scan_states[tab_id] = data

        if data["status"] in ("PHISHING", "SUSPICIOUS"):
            self.mark_url_flagged(tab_id, raw_url)
            prev_safe_url = self.get_valid_previous_safe_url(tab_id, raw_url)
            prev_param = f"&prev={quote(prev_safe_url)}" if prev_safe_url else ""
            redir_param = (
                f"&redirectedFrom={quote(redirect_ctx['redirectedFromHost'])}"
                if redirect_ctx and redirect_ctx.get("redirectedFromHost")
                else ""
            )
            warning_query = (
                f"status={data['status']}&url={quote(raw_url)}&risk={data['risk_score']}"
                f"&tabId={tab_id}{prev_param}{redir_param}&reasons={quote(json.dumps(data.get('reasons', [])))}"
            )
            warning_url = f"chrome-extension://phishlens-id/warning.html?{warning_query}"
            self.navigated_tabs[tab_id] = warning_url
            self.badge_states[tab_id] = "PHISH" if data["status"] == "PHISHING" else "WARN"
        else:
            self.record_safe_navigation(tab_id, raw_url)
            self.navigated_tabs[tab_id] = raw_url
            self.badge_states[tab_id] = "SAFE"

        return data

    def handle_message(self, message, sender_tab_id=None):
        action = message.get("action")
        target_tab_id = sender_tab_id or message.get("tabId")

        if action == "GO_TO_SAFETY":
            if not target_tab_id:
                return {"success": False, "error": "Originating tab ID could not be identified."}

            suspicious_url = message.get("suspiciousUrl") or self.tab_scan_states.get(target_tab_id, {}).get("url")
            candidate_prev = message.get("prevUrl")

            tracked_prev = self.get_valid_previous_safe_url(target_tab_id, suspicious_url)
            target_prev = tracked_prev or (
                candidate_prev
                if candidate_prev
                and candidate_prev != "about:blank"
                and not candidate_prev.startswith("about:")
                and (candidate_prev.startswith("http://") or candidate_prev.startswith("https://"))
                and not self.is_url_flagged(target_tab_id, candidate_prev)
                and candidate_prev.lower() != (suspicious_url or "").lower()
                else None
            )

            self.badge_states[target_tab_id] = ""
            if target_tab_id in self.tab_scan_states:
                del self.tab_scan_states[target_tab_id]
            self.clear_bypasses_for_tab(target_tab_id)

            if target_prev:
                self.navigated_tabs[target_tab_id] = target_prev
                return {"success": True, "destination": target_prev}

            opener_id = self.tab_opener_map.get(target_tab_id)
            if opener_id and opener_id != target_tab_id and opener_id not in self.closed_tabs:
                opener_url = self.navigated_tabs.get(opener_id)
                if (
                    opener_url
                    and (opener_url.startswith("http://") or opener_url.startswith("https://"))
                    and not self.is_url_flagged(opener_id, opener_url)
                    and opener_url.lower() != (suspicious_url or "").lower()
                ):
                    self.active_tab_id = opener_id
                    self.closed_tabs.add(target_tab_id)
                    return {"success": True, "switchedToOpener": True, "destination": opener_url}

            safe_dest = self.SAFE_FALLBACK_URL
            self.navigated_tabs[target_tab_id] = safe_dest
            return {"success": True, "destination": safe_dest}

        if action == "PROCEED_TO_URL":
            raw_target_url = message.get("url")
            if not raw_target_url or not isinstance(raw_target_url, str):
                return {"success": False, "error": "Target URL is invalid or empty."}

            try:
                p = urlparse(raw_target_url)
                if p.scheme not in ("http", "https", "ftp"):
                    return {"success": False, "error": "Invalid protocol."}
            except Exception:
                return {"success": False, "error": "Malformed URL."}

            if not target_tab_id:
                return {"success": False, "error": "Originating tab ID could not be identified."}

            # 1. Add temporary bypass
            self.add_temporary_bypass(target_tab_id, raw_target_url, duration_seconds=180)

            # 2. Update state and badge
            self.badge_states[target_tab_id] = "SAFE"
            self.tab_scan_states[target_tab_id] = {
                "url": raw_target_url,
                "status": "BYPASSED",
                "isScanning": False,
                "timestamp": time.time()
            }

            # 3. Navigate tab to exact original target URL
            self.navigated_tabs[target_tab_id] = raw_target_url
            return {"success": True, "url": raw_target_url}

        return {"error": "Unknown action"}


class TestEdgeExtension(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self):
        self.worker = EdgeBackgroundWorkerMock(self.client)

    def test_scenario_1_paypa1(self):
        tab_id = 101
        test_url = "http://www.paypa1.com/"

        # Navigation intercepted by background worker
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")

        # 1. Verification of classification and risk
        self.assertEqual(scan_result["status"], "PHISHING")
        self.assertEqual(scan_result["risk_score"], 100.0)
        self.assertTrue(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(scan_result["heuristic_detection"]["targeted_brand"], "paypal")

        # 2. Verification of explanation
        explanation = scan_result["reasons"][0]
        self.assertEqual(
            explanation,
            "Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Paypal."
        )

        # 3. Verification of Warning page navigation
        warning_url = self.worker.navigated_tabs[tab_id]
        self.assertTrue(warning_url.startswith("chrome-extension://phishlens-id/warning.html"))
        params = parse_qs(urlparse(warning_url).query)
        self.assertEqual(params["url"][0], test_url)
        self.assertEqual(params["status"][0], "PHISHING")
        self.assertEqual(int(params["tabId"][0]), tab_id)

        # 4. Verification of "Proceed Anyway"
        proceed_response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": test_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)
        self.assertTrue(proceed_response["success"])
        # Must navigate to exact original URL, never legitimate brand
        self.assertEqual(self.worker.navigated_tabs[tab_id], test_url)
        self.assertNotEqual(self.worker.navigated_tabs[tab_id], "https://www.paypal.com/")

        # Verify bypass prevents warning loop on subsequent navigation event
        subsequent_scan = self.worker.process_navigation_scan(tab_id, test_url, "nav_committed")
        self.assertTrue(subsequent_scan.get("bypassed"))
        # Tab remains at original target URL, not redirected back to warning
        self.assertEqual(self.worker.navigated_tabs[tab_id], test_url)

        # 5. Verification of "Go Back to Safety" (new tab fallback to internal safe page, never Google)
        safety_response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": test_url
        }, sender_tab_id=tab_id)
        self.assertTrue(safety_response["success"])
        self.assertEqual(self.worker.navigated_tabs[tab_id], EdgeBackgroundWorkerMock.SAFE_FALLBACK_URL)
        self.assertNotIn("google.com", self.worker.navigated_tabs[tab_id])

    def test_scenario_2_paypal_official(self):
        tab_id = 102
        test_url = "https://www.paypal.com/"

        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")

        self.assertEqual(scan_result["status"], "LEGITIMATE")
        self.assertEqual(scan_result["risk_score"], 0.0)
        self.assertFalse(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertTrue(any("Verified official domain for Paypal" in r for r in scan_result["reasons"]))
        # No warning page redirect; tab navigates directly to authentic website
        self.assertEqual(self.worker.navigated_tabs[tab_id], test_url)

    def test_scenario_3_qa1am(self):
        tab_id = 103
        test_url = "http://www.qa1am.com/"

        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")

        # 1. Verification of classification and risk
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertGreaterEqual(scan_result["risk_score"], 40.0)
        self.assertLessEqual(scan_result["risk_score"], 69.0)
        self.assertTrue(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(scan_result["heuristic_detection"]["targeted_brand"], "qalam")

        # 2. Verification of explanation
        explanation = scan_result["reasons"][0]
        self.assertEqual(
            explanation,
            "Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Qalam."
        )

        # 3. Verification of Warning page navigation in Suspicious mode
        warning_url = self.worker.navigated_tabs[tab_id]
        self.assertTrue(warning_url.startswith("chrome-extension://phishlens-id/warning.html"))
        params = parse_qs(urlparse(warning_url).query)
        self.assertEqual(params["url"][0], test_url)
        self.assertEqual(params["status"][0], "SUSPICIOUS")

        # 4. Verification of "Proceed Anyway"
        proceed_response = self.worker.handle_message({
            "action": "PROCEED_TO_URL",
            "url": test_url,
            "tabId": tab_id
        }, sender_tab_id=tab_id)
        self.assertTrue(proceed_response["success"])
        # Must navigate to exact original URL, never legitimate brand
        self.assertEqual(self.worker.navigated_tabs[tab_id], test_url)
        self.assertNotEqual(self.worker.navigated_tabs[tab_id], "https://www.qalam.com/")

        # Verify bypass prevents warning loop
        subsequent_scan = self.worker.process_navigation_scan(tab_id, test_url, "nav_committed")
        self.assertTrue(subsequent_scan.get("bypassed"))
        self.assertEqual(self.worker.navigated_tabs[tab_id], test_url)

        # 5. Verification of "Go Back to Safety" (new tab fallback to internal safe page, never Google)
        safety_response = self.worker.handle_message({
            "action": "GO_TO_SAFETY",
            "tabId": tab_id,
            "suspiciousUrl": test_url
        }, sender_tab_id=tab_id)
        self.assertTrue(safety_response["success"])
        self.assertEqual(self.worker.navigated_tabs[tab_id], EdgeBackgroundWorkerMock.SAFE_FALLBACK_URL)
        self.assertNotIn("google.com", self.worker.navigated_tabs[tab_id])

    def test_scenario_4_qalam_official(self):
        tab_id = 104
        test_url = "https://www.qalam.com/"

        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")

        self.assertEqual(scan_result["status"], "LEGITIMATE")
        self.assertEqual(scan_result["risk_score"], 0.0)
        self.assertFalse(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertTrue(any("Verified official domain for Qalam" in r for r in scan_result["reasons"]))
        # No warning page redirect; tab navigates directly to authentic website
        self.assertEqual(self.worker.navigated_tabs[tab_id], test_url)

    def test_scenario_5_g00gle(self):
        tab_id = 105
        test_url = "http://www.g00gle.com/"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertTrue(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(
            scan_result["reasons"][0],
            "Possible typosquatting: the domain uses the number 0 instead of the letter o in a name resembling Google."
        )
        self.assertTrue(self.worker.navigated_tabs[tab_id].startswith("chrome-extension://phishlens-id/warning.html"))

    def test_scenario_6_amaz0n(self):
        tab_id = 106
        test_url = "http://www.amaz0n.com/"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertTrue(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(
            scan_result["reasons"][0],
            "Possible typosquatting: the domain uses the number 0 instead of the letter o in a name resembling Amazon."
        )

    def test_scenario_7_rnicrosoft(self):
        tab_id = 107
        test_url = "http://www.rnicrosoft.com/"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertTrue(scan_result["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(
            scan_result["reasons"][0],
            "Possible typosquatting: the domain uses 'rn' instead of the letter m in a name resembling Microsoft."
        )

    def test_scenario_8_raw_ip(self):
        tab_id = 108
        test_url = "http://192.0.2.10/login/verify"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")
        self.assertEqual(scan_result["risk_score"], 100.0)
        self.assertTrue(self.worker.navigated_tabs[tab_id].startswith("chrome-extension://phishlens-id/warning.html"))

    def test_scenario_9_accounts_google_verify(self):
        tab_id = 109
        test_url = "http://accounts.google.com.verify.test/login"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")
        self.assertEqual(scan_result["risk_score"], 100.0)

    def test_scenario_10_userinfo_deception(self):
        tab_id = 110
        test_url = "http://trusted.example@evil.test/login"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "PHISHING")
        self.assertGreaterEqual(scan_result["risk_score"], 75.0)

    def test_scenario_11_secure_login_synthetic(self):
        tab_id = 111
        test_url = "http://secure-login.test/account/verify"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertGreaterEqual(scan_result["risk_score"], 45.0)
        self.assertLessEqual(scan_result["risk_score"], 69.0)

    def test_scenario_12_invoice_payment_synthetic(self):
        tab_id = 112
        test_url = "http://invoice-payment.test/document/view?id=83921"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertGreaterEqual(scan_result["risk_score"], 45.0)
        self.assertLessEqual(scan_result["risk_score"], 69.0)

    def test_scenario_13_random_nonexistent(self):
        tab_id = 113
        test_url = "http://example-nonexistent-domain.test/"
        scan_result = self.worker.process_navigation_scan(tab_id, test_url, "nav_before")
        self.assertEqual(scan_result["status"], "SUSPICIOUS")
        self.assertFalse(scan_result["domain_verification"]["verified"])
        self.assertEqual(scan_result["domain_verification"]["label"], "Domain could not be verified")
        self.assertEqual(scan_result["checks"]["domain_similarity"]["label"], "Domain Unverified")
        self.assertNotEqual(scan_result["summary"], "Website appears authentic and safe to visit.")

    def test_scenario_14_multi_tab_isolation(self):
        # Tab A accesses phishing URL and bypasses it
        tab_a = 201
        tab_b = 202
        phish_url = "http://www.paypa1.com/"

        # Tab A scan -> warning page
        self.worker.process_navigation_scan(tab_a, phish_url, "nav_before")
        self.assertTrue(self.worker.navigated_tabs[tab_a].startswith("chrome-extension://phishlens-id/warning.html"))

        # User chooses Proceed Anyway in Tab A
        self.worker.handle_message({"action": "PROCEED_TO_URL", "url": phish_url, "tabId": tab_a}, sender_tab_id=tab_a)
        self.assertEqual(self.worker.navigated_tabs[tab_a], phish_url)
        self.assertTrue(self.worker.has_temporary_bypass(tab_a, phish_url))

        # Tab B visits the same phishing URL: Must NOT be bypassed! Must trigger warning page!
        self.assertFalse(self.worker.has_temporary_bypass(tab_b, phish_url))
        self.worker.process_navigation_scan(tab_b, phish_url, "nav_before")
        self.assertTrue(self.worker.navigated_tabs[tab_b].startswith("chrome-extension://phishlens-id/warning.html"))


if __name__ == "__main__":
    unittest.main()

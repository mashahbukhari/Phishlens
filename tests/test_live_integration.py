"""
PhishLens - Live Integration Test Runner
Spins up backend server on test port 5005 and verifies all required test scenarios.
"""

import json
import os
import subprocess
import sys
import time
import urllib.request

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_integration_tests():
    port = 5005
    env = os.environ.copy()
    env["PHISHLENS_PORT"] = str(port)
    env["PYTHONPATH"] = PROJECT_DIR

    print(f"[*] Starting backend test process on port {port}...")
    proc = subprocess.Popen(
        [sys.executable, "-m", "backend.app"],
        cwd=PROJECT_DIR,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    base_url = f"http://127.0.0.1:{port}"
    # Wait for server to become ready
    server_ready = False
    for attempt in range(20):
        try:
            req = urllib.request.Request(f"{base_url}/api/health")
            with urllib.request.urlopen(req, timeout=2) as resp:
                if resp.status == 200:
                    server_ready = True
                    break
        except Exception:
            time.sleep(0.5)

    if not server_ready:
        proc.terminate()
        raise TimeoutError("Flask backend server failed to start within timeout.")

    try:

        # 1. Health check
        req = urllib.request.Request(f"{base_url}/api/health")
        with urllib.request.urlopen(req, timeout=5) as resp:
            health = json.loads(resp.read().decode())
            print(f"[✓] Health Check: Status={health['status']}, Model={health['model_type']}")

        def scan(url, wp=None):
            body = json.dumps({"url": url, "webpage_features": wp}).encode("utf-8")
            r = urllib.request.Request(f"{base_url}/api/scan", data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(r, timeout=5) as response:
                return json.loads(response.read().decode())

        # Scenario 1: Normal legitimate website
        res1 = scan("https://www.google.com")
        assert res1["status"] == "LEGITIMATE", f"Expected LEGITIMATE, got {res1['status']}"
        assert res1["risk_score"] <= 20.0
        print(f"[✓] Test 1 (Legitimate): google.com -> {res1['status']} (Risk: {res1['risk_score']})")

        # Scenario 2: Known phishing test URL from dataset
        res2 = scan("http://micros0ft-account-protection.live-support.net/auth/verify.aspx")
        assert res2["status"] == "PHISHING", f"Expected PHISHING, got {res2['status']}"
        assert res2["risk_score"] >= 70.0
        print(f"[✓] Test 2 (Known Phishing): micros0ft-account... -> {res2['status']} (Risk: {res2['risk_score']})")

        # Scenario 3: Suspicious-looking URL whose domain does not exist
        res3 = scan("http://paypal-login-security-check-93827.example")
        assert res3["status"] == "PHISHING", f"Expected PHISHING, got {res3['status']}"
        assert res3["risk_score"] >= 70.0
        assert res3["heuristic_detection"]["impersonation_detected"] is True
        print(f"[✓] Test 3 (Non-existent Domain URL Analysis): paypal-login...example -> {res3['status']} (Risk: {res3['risk_score']})")

        # Scenario 4: Typosquatting example
        res4 = scan("http://paypa1.com/login")
        assert res4["status"] == "PHISHING"
        assert res4["heuristic_detection"]["typosquatting_detected"] is True
        print(f"[✓] Test 4 (Typosquatting): paypa1.com -> {res4['status']} (Risk: {res4['risk_score']})")

        # Scenario 5: HTTPS website does NOT automatically make it legitimate
        res5 = scan("https://paypa1.com/login")
        assert res5["status"] == "PHISHING"
        assert res5["risk_score"] >= 70.0
        print(f"[✓] Test 5 (HTTPS Typosquatting): https://paypa1.com -> {res5['status']} (Risk: {res5['risk_score']})")

        # Scenario 6: Webpage features with external credential form
        res6 = scan("http://auth-service-portal.xyz/login", {
            "num_login_forms": 1,
            "num_password_inputs": 1,
            "external_form_action_count": 1,
            "page_title": "Microsoft Online Login"
        })
        assert res6["status"] == "PHISHING", f"Expected PHISHING, got {res6['status']}"
        assert res6["checks"]["form_safety"]["status"] == "fail"
        print(f"[✓] Test 6 (External Form Leak): -> {res6['status']} (Risk: {res6['risk_score']}, Form: {res6['checks']['form_safety']['label']})")

        # Scenario 7: Verify all 5 structured checks exist
        checks = res1["checks"]
        for c in ["url_structure", "domain_similarity", "https", "entropy", "form_safety"]:
            assert c in checks
            assert "status" in checks[c]
            assert "label" in checks[c]
        print(f"[✓] Test 7 (Structured Checks): All 5 diagnostic checks populated cleanly")

        # Scenario 8: Suspicious unseen domain with alphanumeric substitution (qa1am.com)
        res8 = scan("http://www.qa1am.com")
        assert res8["status"] == "SUSPICIOUS", f"Expected SUSPICIOUS for qa1am.com, got {res8['status']}"
        assert 40.0 <= res8["risk_score"] <= 69.0, f"Expected risk 40-69, got {res8['risk_score']}"
        print(f"[✓] Test 8 (Suspicious Alphanumeric): qa1am.com -> {res8['status']} (Risk: {res8['risk_score']})")

        print("\n[★] ALL LIVE INTEGRATION SCENARIOS VERIFIED SUCCESSFULLY!")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
        print("[*] Terminated backend test process.")


if __name__ == "__main__":
    run_integration_tests()

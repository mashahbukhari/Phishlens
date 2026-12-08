import json
import unittest
from backend.app import create_app

class TestFourUrls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def test_1_paypa1(self):
        res = self.client.post("/api/scan", json={"url": "http://www.paypa1.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        print("\n--- Test 1: http://www.paypa1.com/ ---")
        print(f"Status: {data['status']}")
        print(f"Risk Score: {data['risk_score']}")
        print(f"Typosquatting Detected: {data['heuristic_detection']['typosquatting_detected']}")
        print(f"Targeted Brand: {data['heuristic_detection']['targeted_brand']}")
        print("Reasons:")
        for r in data["reasons"]:
            print(f"  * {r}")
        
        self.assertEqual(data["status"], "PHISHING")
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "paypal")
        reasons_str = " ".join(data["reasons"])
        self.assertIn("Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Paypal.", reasons_str)

    def test_2_paypal(self):
        res = self.client.post("/api/scan", json={"url": "https://www.paypal.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        print("\n--- Test 2: https://www.paypal.com/ ---")
        print(f"Status: {data['status']}")
        print(f"Risk Score: {data['risk_score']}")
        print(f"Typosquatting Detected: {data['heuristic_detection']['typosquatting_detected']}")
        print("Reasons:")
        for r in data["reasons"]:
            print(f"  * {r}")
        
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertFalse(data["heuristic_detection"]["typosquatting_detected"])
        self.assertLessEqual(data["risk_score"], 10.0)

    def test_3_qa1am(self):
        res = self.client.post("/api/scan", json={"url": "http://www.qa1am.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        print("\n--- Test 3: http://www.qa1am.com/ ---")
        print(f"Status: {data['status']}")
        print(f"Risk Score: {data['risk_score']}")
        print(f"Typosquatting Detected: {data['heuristic_detection']['typosquatting_detected']}")
        print(f"Targeted Brand: {data['heuristic_detection']['targeted_brand']}")
        print("Reasons:")
        for r in data["reasons"]:
            print(f"  * {r}")
        
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        self.assertEqual(data["heuristic_detection"]["targeted_brand"], "qalam")
        reasons_str = " ".join(data["reasons"])
        self.assertIn("Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Qalam.", reasons_str)

    def test_4_qalam(self):
        res = self.client.post("/api/scan", json={"url": "https://www.qalam.com/"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        print("\n--- Test 4: https://www.qalam.com/ ---")
        print(f"Status: {data['status']}")
        print(f"Risk Score: {data['risk_score']}")
        print(f"Typosquatting Detected: {data['heuristic_detection']['typosquatting_detected']}")
        print("Reasons:")
        for r in data["reasons"]:
            print(f"  * {r}")
        
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertFalse(data["heuristic_detection"]["typosquatting_detected"])
        self.assertLessEqual(data["risk_score"], 10.0)

if __name__ == "__main__":
    unittest.main()

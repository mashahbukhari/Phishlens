import unittest
from backend.app import create_app

class TestEvaluationPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def test_paypa1_typosquat(self):
        res = self.client.post("/api/scan", json={"url": "http://www.paypa1.com"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 70.0)
        self.assertEqual(data["model_evaluation"]["prediction"], "PHISHING")
        self.assertGreaterEqual(data["model_evaluation"]["phishing_probability"], 0.70)
        self.assertTrue(data["heuristic_detection"]["typosquatting_detected"])
        # Check reasons
        reasons_text = " ".join(data["reasons"])
        self.assertIn("Machine Learning URL Analysis", reasons_text)
        self.assertIn("Possible typosquatting", reasons_text)

    def test_qa1am_suspicious(self):
        res = self.client.post("/api/scan", json={"url": "http://www.qa1am.com"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "SUSPICIOUS")
        self.assertGreaterEqual(data["risk_score"], 40.0)
        self.assertLessEqual(data["risk_score"], 69.0)
        reasons_text = " ".join(data["reasons"])
        self.assertIn("Possible typosquatting", reasons_text)
        self.assertIn("Machine Learning URL Analysis", reasons_text)

    def test_google_legitimate(self):
        res = self.client.post("/api/scan", json={"url": "https://www.google.com"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 15.0)
        self.assertEqual(data["model_evaluation"]["prediction"], "LEGITIMATE")

    def test_paypal_legitimate(self):
        res = self.client.post("/api/scan", json={"url": "https://www.paypal.com"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 15.0)
        self.assertEqual(data["model_evaluation"]["prediction"], "LEGITIMATE")

    def test_paypal_deep_phish(self):
        res = self.client.post("/api/scan", json={"url": "http://paypal-login-security-check-93827.example/auth/signin.php"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "PHISHING")
        self.assertGreaterEqual(data["risk_score"], 80.0)
        self.assertEqual(data["model_evaluation"]["prediction"], "PHISHING")

    def test_wikipedia_legitimate(self):
        res = self.client.post("/api/scan", json={"url": "https://en.wikipedia.org/wiki/Phishing"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "LEGITIMATE")
        self.assertLessEqual(data["risk_score"], 15.0)

    def test_unseen_clean_domain(self):
        res = self.client.post("/api/scan", json={"url": "http://my-new-unseen-blog.org"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        # Unseen blog with no deceptive tokens or digit substitutions should be legitimate or low risk (only +8 for HTTP)
        self.assertIn(data["status"], ["LEGITIMATE", "SUSPICIOUS"])
        self.assertLessEqual(data["risk_score"], 40.0)

if __name__ == "__main__":
    unittest.main()

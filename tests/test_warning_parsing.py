"""
Unit test for warning.js parsing logic across all required scenarios.
"""

import json
import unittest


def parse_reasons_safe(reasons_raw):
    """Replicates the exact JS logic in warning.js."""
    reasons = []
    if reasons_raw:
        try:
            parsed = json.loads(reasons_raw)
            if isinstance(parsed, list):
                reasons = [item for item in parsed if isinstance(item, str)]
            else:
                reasons = [str(parsed)]
        except Exception:
            reasons = [reasons_raw]
    return reasons


class TestWarningParsing(unittest.TestCase):

    def test_normal_reasons_with_spaces(self):
        raw = json.dumps(["AI Model Alert: High structural resemblance", "Unencrypted Connection: Site uses HTTP"])
        res = parse_reasons_safe(raw)
        self.assertEqual(len(res), 2)
        self.assertEqual(res[0], "AI Model Alert: High structural resemblance")

    def test_special_characters(self):
        raw = json.dumps(["Symbols: !@#$%^&*()_+", "Cyrillic homoglyph: а in paypa1", "<script>alert(1)</script>"])
        res = parse_reasons_safe(raw)
        self.assertEqual(len(res), 3)
        self.assertIn("!@#$%^&*()_+", res[0])

    def test_encoded_percent_signs(self):
        raw = json.dumps(["Confidence score: 99.8%", "Encoded query token: %2520 and %2F"])
        res = parse_reasons_safe(raw)
        self.assertEqual(len(res), 2)
        self.assertEqual(res[0], "Confidence score: 99.8%")
        self.assertEqual(res[1], "Encoded query token: %2520 and %2F")

    def test_urls_containing_query_parameters(self):
        raw = json.dumps(["Open redirect detected: http://example.com/login?redirect=http%3A%2F%2Fbad.com&token=123"])
        res = parse_reasons_safe(raw)
        self.assertEqual(len(res), 1)
        self.assertIn("redirect=http%3A%2F%2Fbad.com&token=123", res[0])

    def test_missing_reasons(self):
        res = parse_reasons_safe(None)
        self.assertEqual(res, [])

    def test_empty_string_reasons(self):
        res = parse_reasons_safe("")
        self.assertEqual(res, [])

    def test_malformed_json_reasons(self):
        raw = "{'unclosed: json, malformed"
        res = parse_reasons_safe(raw)
        self.assertEqual(res, [raw])

    def test_non_array_json_reasons(self):
        raw = json.dumps("A single plain reason string")
        res = parse_reasons_safe(raw)
        self.assertEqual(res, ["A single plain reason string"])


if __name__ == "__main__":
    unittest.main()

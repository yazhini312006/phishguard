"""Automated unit and integration tests for PhishGuard."""

from __future__ import annotations

import unittest

from app import create_app
from phishguard.features import FEATURE_NAMES, analyze_url_signals, extract_features, normalize_url
from phishguard.predictor import PhishGuardPredictor


class TestFeatureExtraction(unittest.TestCase):
    def test_normalize_adds_scheme_and_rejects_empty(self) -> None:
        self.assertEqual(normalize_url("example.com/login"), "http://example.com/login")
        with self.assertRaises(ValueError):
            normalize_url("   ")

    def test_extracts_all_expected_features(self) -> None:
        feats = extract_features("https://docs.python.org/3/library/urllib.html")
        self.assertEqual(set(feats.keys()), set(FEATURE_NAMES))
        self.assertEqual(feats["is_https"], 1.0)
        self.assertEqual(feats["has_ip_address"], 0.0)
        self.assertEqual(feats["num_subdomains"], 1.0)

    def test_detects_phishing_indicators(self) -> None:
        feats = extract_features("http://www.paypal.com@evil.tk//verify/login")
        self.assertEqual(feats["has_ip_address"], 0.0)  # netloc before @ is ignored; host is evil.tk
        self.assertEqual(feats["has_at_symbol"], 1.0)
        self.assertEqual(feats["has_suspicious_tld"], 1.0)
        self.assertEqual(feats["has_double_slash_redirect"], 1.0)
        self.assertGreaterEqual(feats["suspicious_keyword_count"], 2.0)

    def test_detects_ip_host_and_port(self) -> None:
        feats = extract_features("http://192.168.45.12:8080/microsoft/login/update.html")
        self.assertEqual(feats["has_ip_address"], 1.0)
        self.assertEqual(feats["has_port"], 1.0)
        signals = analyze_url_signals(feats)
        labels = {s["label"] for s in signals}
        self.assertIn("IP-Based Host", labels)
        self.assertIn("Explicit Port", labels)

    def test_detects_punycode_and_shortener(self) -> None:
        puny = extract_features("https://xn--payp-9ab.com/login")
        self.assertEqual(puny["has_punycode"], 1.0)
        short = extract_features("https://bit.ly/3xYzAbC")
        self.assertEqual(short["has_shortening_service"], 1.0)


class TestPredictorAndFlaskApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.predictor = PhishGuardPredictor()
        cls.app = create_app(cls.predictor)
        cls.app.testing = True
        cls.client = cls.app.test_client()

    def test_predictor_distinguishes_legit_and_phishing(self) -> None:
        legit = self.predictor.predict("https://github.com/scikit-learn/scikit-learn")
        self.assertEqual(legit["verdict"], "Legitimate")
        self.assertFalse(legit["is_phishing"])

        phish = self.predictor.predict("http://paypal-login-verify.tk/auth/confirm?session=abc123")
        self.assertEqual(phish["verdict"], "Phishing")
        self.assertTrue(phish["is_phishing"])
        self.assertGreater(phish["phishing_probability"], 65.0)

    def test_health_and_metrics_routes(self) -> None:
        health_res = self.client.get("/health")
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.get_json()["status"], "ok")

        metrics_res = self.client.get("/api/metrics")
        self.assertEqual(metrics_res.status_code, 200)
        self.assertIn("metrics", metrics_res.get_json())

    def test_index_renders_html(self) -> None:
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"PhishGuard", res.data)

    def test_predict_api_valid_and_invalid_payloads(self) -> None:
        bad_res = self.client.post("/api/predict", json={"url": ""})
        self.assertEqual(bad_res.status_code, 400)

        good_res = self.client.post(
            "/api/predict",
            json={"url": "https://scikit-learn.org/stable/modules/ensemble.html"},
        )
        self.assertEqual(good_res.status_code, 200)
        data = good_res.get_json()
        self.assertEqual(data["verdict"], "Legitimate")
        self.assertIn("features", data)
        self.assertIn("signals", data)


if __name__ == "__main__":
    unittest.main()

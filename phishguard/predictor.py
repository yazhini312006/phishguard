"""Model loading and real-time phishing URL prediction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from .features import FEATURE_NAMES, analyze_url_signals, extract_features, normalize_url

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishguard_rf.joblib"
DEFAULT_METRICS_PATH = Path(__file__).resolve().parent.parent / "models" / "metrics.json"


class PhishGuardPredictor:
    """Loads a trained Random Forest bundle and predicts URL phishing risk."""

    def __init__(
        self,
        model_path: str | Path = DEFAULT_MODEL_PATH,
        metrics_path: str | Path = DEFAULT_METRICS_PATH,
    ) -> None:
        self.model_path = Path(model_path)
        self.metrics_path = Path(metrics_path)
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Trained model not found at {self.model_path}. "
                "Run 'python scripts/train_model.py' first."
            )
        bundle = joblib.load(self.model_path)
        self.model = bundle["model"]
        self.feature_names: list[str] = bundle.get("feature_names", FEATURE_NAMES)
        self.model_name: str = bundle.get("model_name", "RandomForestClassifier")
        self.metrics: dict[str, Any] = self._load_metrics()

    def _load_metrics(self) -> dict[str, Any]:
        if not self.metrics_path.exists():
            return {}
        with self.metrics_path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def predict(self, raw_url: str) -> dict[str, Any]:
        """Analyze a single URL and return verdict, probabilities, and feature details."""
        normalized_url = normalize_url(raw_url)
        features = extract_features(normalized_url)
        vector = np.array([[features[name] for name in self.feature_names]], dtype=float)

        proba = self.model.predict_proba(vector)[0]
        # Class 0 = legitimate, Class 1 = phishing
        legit_prob = float(proba[0])
        phish_prob = float(proba[1])

        if phish_prob >= 0.65:
            verdict = "Phishing"
            is_phishing = True
        elif phish_prob >= 0.40:
            verdict = "Suspicious"
            is_phishing = True
        else:
            verdict = "Legitimate"
            is_phishing = False

        confidence = max(legit_prob, phish_prob)
        signals = analyze_url_signals(features)

        return {
            "input_url": raw_url,
            "normalized_url": normalized_url,
            "verdict": verdict,
            "is_phishing": is_phishing,
            "phishing_probability": round(phish_prob * 100, 2),
            "legitimate_probability": round(legit_prob * 100, 2),
            "confidence": round(confidence * 100, 2),
            "features": features,
            "signals": signals,
            "model_name": self.model_name,
        }

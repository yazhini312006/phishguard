"""PhishGuard: Flask-Based Phishing Website Detection System."""

from __future__ import annotations

import os

from flask import Flask, jsonify, render_template, request

from phishguard.predictor import PhishGuardPredictor


def create_app(predictor: PhishGuardPredictor | None = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config["PREDICTOR"] = predictor

    def get_predictor() -> PhishGuardPredictor:
        if app.config["PREDICTOR"] is None:
            app.config["PREDICTOR"] = PhishGuardPredictor()
        return app.config["PREDICTOR"]

    @app.get("/")
    def index():
        metrics = get_predictor().metrics
        return render_template("index.html", metrics=metrics)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "phishguard"})

    @app.get("/api/metrics")
    def api_metrics():
        return jsonify(get_predictor().metrics)

    @app.post("/api/predict")
    def api_predict():
        payload = request.get_json(silent=True) or {}
        url = payload.get("url", "")
        if not isinstance(url, str) or not url.strip():
            return jsonify({"error": "Please provide a non-empty 'url' string."}), 400
        try:
            result = get_predictor().predict(url)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(result)

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    is_cloud = "PORT" in os.environ
    app.run(
        host="0.0.0.0" if is_cloud else "127.0.0.1",
        port=port,
        debug=not is_cloud,
    )

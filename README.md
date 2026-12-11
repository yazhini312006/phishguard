# PhishGuard: A Flask-Based Phishing Website Detection System

PhishGuard is a real-time phishing website detection system powered by a **Random Forest** classifier and **23 lexical & structural URL features**, served through a **Flask** web interface and JSON API.

## Project Structure

```text
phishguard/
├── app.py                      # Flask web app & REST API (/api/predict, /api/metrics, /health)
├── phishguard/
│   ├── __init__.py
│   ├── features.py             # URL normalization, 23-feature extraction, and risk signal analyzer
│   └── predictor.py            # Model loader and real-time inference
├── scripts/
│   ├── generate_dataset.py     # Generates balanced 4,000-URL synthetic benchmark dataset
│   └── train_model.py          # Trains Random Forest, compares baselines, saves artifacts
├── data/
│   └── urls_dataset.csv        # Generated training/evaluation dataset
├── models/
│   ├── phishguard_rf.joblib    # Serialized Random Forest model bundle
│   └── metrics.json            # Evaluation metrics, confusion matrix, and feature importances
├── templates/index.html        # Interactive web UI
├── static/
│   ├── style.css
│   └── app.js
├── tests/test_phishguard.py    # Unit and Flask integration tests
└── requirements.txt
```

## Quick Start

1. **Install dependencies** (if not already installed):
   ```bash
   pip install -r requirements.txt
   ```

2. **Generate dataset & train the Random Forest model**:
   ```bash
   python scripts/generate_dataset.py
   python scripts/train_model.py
   ```
   > **Note:** By default, `train_model.py` trains on the generated 4,000-URL synthetic benchmark in `data/urls_dataset.csv`. You can replace `data/urls_dataset.csv` with any CSV containing `url` and `label` (`0` = legitimate, `1` = phishing) columns and re-run `python scripts/train_model.py`.

3. **Run the Flask web application**:
   ```bash
   python app.py
   ```
   Then open `http://127.0.0.1:5000` in your browser.

4. **Run the test suite**:
   ```bash
   python -m unittest discover -s tests -v
   ```

## API Usage

`POST /api/predict`
```json
{
  "url": "http://paypal-login-verify.tk/auth/confirm?session=a8f92k10"
}
```
Returns the predicted verdict (`Legitimate`, `Suspicious`, or `Phishing`), phishing probability, confidence score, human-readable risk signals, and all 23 extracted URL features.

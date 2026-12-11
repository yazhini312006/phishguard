"""Train and evaluate the Random Forest phishing detection model."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from phishguard.features import FEATURE_NAMES, feature_vector  # noqa: E402
from scripts.generate_dataset import generate_dataset  # noqa: E402

DATASET_PATH = PROJECT_ROOT / "data" / "urls_dataset.csv"
MODEL_PATH = PROJECT_ROOT / "models" / "phishguard_rf.joblib"
METRICS_PATH = PROJECT_ROOT / "models" / "metrics.json"


def _evaluate_classifier(clf, x_test: np.ndarray, y_test: np.ndarray) -> dict[str, float]:
    y_pred = clf.predict(x_test)
    y_prob = clf.predict_proba(x_test)[:, 1]
    return {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred)), 4),
        "recall": round(float(recall_score(y_test, y_pred)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
    }


def train(dataset_path: Path = DATASET_PATH) -> dict:
    """Load dataset, extract URL features, train Random Forest, and save artifacts."""
    if not dataset_path.exists():
        generate_dataset()

    df = pd.read_csv(dataset_path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset CSV must contain 'url' and 'label' columns.")

    vectors = [feature_vector(str(u)) for u in df["url"]]
    x = np.array(vectors, dtype=float)
    y = df["label"].astype(int).to_numpy()

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, random_state=42, stratify=y
    )

    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=18,
        min_samples_split=4,
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(x_train, y_train)
    rf_metrics = _evaluate_classifier(rf, x_test, y_test)
    cm = confusion_matrix(y_test, rf.predict(x_test)).tolist()

    # Baseline comparisons for reporting
    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=42))
    lr.fit(x_train, y_train)
    dt = DecisionTreeClassifier(max_depth=12, random_state=42)
    dt.fit(x_train, y_train)

    importances = sorted(
        [
            {"feature": name, "importance": round(float(imp), 4)}
            for name, imp in zip(FEATURE_NAMES, rf.feature_importances_)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": rf,
            "feature_names": FEATURE_NAMES,
            "model_name": "RandomForestClassifier (200 trees)",
        },
        MODEL_PATH,
    )

    report = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_size": int(len(df)),
        "train_size": int(len(x_train)),
        "test_size": int(len(x_test)),
        "feature_count": len(FEATURE_NAMES),
        "primary_model": "Random Forest",
        "metrics": rf_metrics,
        "confusion_matrix": {
            "labels": ["Legitimate (0)", "Phishing (1)"],
            "matrix": cm,
        },
        "model_comparison": {
            "Random Forest": rf_metrics,
            "Decision Tree": _evaluate_classifier(dt, x_test, y_test),
            "Logistic Regression": _evaluate_classifier(lr, x_test, y_test),
        },
        "feature_importances": importances,
    }

    with METRICS_PATH.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    return report


if __name__ == "__main__":
    summary = train()
    print(json.dumps(summary["metrics"], indent=2))
    print("Model comparison:")
    for name, vals in summary["model_comparison"].items():
        print(f"  {name}: accuracy={vals['accuracy']}, f1={vals['f1_score']}, roc_auc={vals['roc_auc']}")

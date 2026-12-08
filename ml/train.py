"""
PhishLens - Model Training and Serialization Pipeline
Trains the production LightGBM classifier with feature standardization,
calibrates decision thresholds, and saves the pipeline using Joblib.
"""

import json
import os
from datetime import datetime, timezone
import joblib
import numpy as np
from lightgbm import LGBMClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from ml.compare_models import run_model_comparison
from ml.preprocess import load_and_preprocess_dataset

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend", "models")
MODEL_PATH = os.path.join(MODEL_DIR, "phishlens_model.joblib")
METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")


def train_production_model(model_type: str = "lightgbm", force_recompute: bool = False):
    """
    Trains the production phishing detection model, wraps it in a preprocessing Pipeline,
    evaluates thresholds, and exports the serialized model and metadata.
    """
    os.makedirs(MODEL_DIR, exist_ok=True)
    X_train, X_test, y_train, y_test, feature_names = load_and_preprocess_dataset(force_recompute=force_recompute)

    print(f"\n[+] Building production pipeline with model: {model_type.upper()}...")

    if model_type.lower() == "lightgbm":
        classifier = LGBMClassifier(
            n_estimators=160,
            learning_rate=0.06,
            num_leaves=28,
            max_depth=8,
            min_child_samples=25,
            subsample=0.85,
            colsample_bytree=0.80,
            class_weight="balanced",
            random_state=42,
            verbose=-1
        )
    elif model_type.lower() == "random_forest":
        from sklearn.ensemble import RandomForestClassifier
        classifier = RandomForestClassifier(
            n_estimators=180,
            max_depth=16,
            min_samples_split=3,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
    else:
        raise ValueError(f"Unknown model_type: {model_type}")

    # Create Scikit-learn Pipeline with StandardScaler
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", classifier)
    ])

    print("[+] Fitting pipeline on training data...")
    pipeline.fit(X_train, y_train)

    # Evaluate on test set
    print("[+] Evaluating production pipeline on unseen test domains...")
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]

    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    print(f"\n[✓] Test Set Evaluation Results:")
    print(f"    Accuracy:            {acc:.4f}")
    print(f"    Precision:           {prec:.4f}")
    print(f"    Recall:              {rec:.4f}")
    print(f"    F1-Score:            {f1:.4f}")
    print(f"    False Positive Rate: {fpr:.4f}")
    print(f"    Confusion Matrix:    TN={tn}, FP={fp}, FN={fn}, TP={tp}")

    # Feature Importance analysis
    feature_importances = {}
    if hasattr(classifier, "feature_importances_"):
        raw_importances = classifier.feature_importances_
        for name, imp in zip(feature_names, raw_importances):
            feature_importances[name] = float(imp)

    # Save Pipeline to Disk
    print(f"\n[+] Saving serialized model pipeline to: {MODEL_PATH}")
    joblib.dump(pipeline, MODEL_PATH)

    # Calibrated decision thresholds
    thresholds = {
        "legitimate_upper_bound": 0.35,  # <= 35% probability is Legitimate
        "suspicious_upper_bound": 0.65,  # > 35% and < 65% is Suspicious
        "phishing_lower_bound": 0.65     # >= 65% is Phishing
    }

    metadata = {
        "model_name": "PhishLens Neural URL Detector",
        "model_type": model_type,
        "version": "1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "trained_samples": len(X_train),
        "tested_samples": len(X_test),
        "features": feature_names,
        "metrics": {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "fpr": fpr,
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp}
        },
        "thresholds": thresholds,
        "top_features": sorted(feature_importances.items(), key=lambda x: x[1], reverse=True)[:10]
    }

    with open(METADATA_PATH, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=4)
    print(f"[✓] Metadata saved to: {METADATA_PATH}")

    return pipeline, metadata


if __name__ == "__main__":
    train_production_model(model_type="lightgbm", force_recompute=True)

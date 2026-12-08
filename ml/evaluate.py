"""
PhishLens - Model Evaluation and Inference Test Suite
Evaluates the serialized production Joblib pipeline on test benchmarks,
displays confusion matrix, metrics, and runs sample inferencing on legitimate and malicious URLs.
"""

import json
import os
import joblib
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from backend.features.url_features import extract_url_features_batch, FEATURE_NAMES
from ml.preprocess import load_and_preprocess_dataset

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend", "models")
MODEL_PATH = os.path.join(MODEL_DIR, "phishlens_model.joblib")
METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")


def evaluate_saved_model():
    """Evaluates the production model loaded from disk against the holdout test set."""
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model not found at {MODEL_PATH}. Run 'python -m ml.train' first.")

    print(f"[+] Loading production model from: {MODEL_PATH}")
    model = joblib.load(MODEL_PATH)

    if os.path.exists(METADATA_PATH):
        with open(METADATA_PATH, "r", encoding="utf-8") as f:
            metadata = json.load(f)
            print(f"[i] Model Info: {metadata.get('model_name')} ({metadata.get('model_type')})")
            print(f"[i] Trained at: {metadata.get('created_at')}")
            print(f"[i] Top Features: {[x[0] for x in metadata.get('top_features', [])[:5]]}")

    # Load holdout test data
    _, X_test, _, y_test, _ = load_and_preprocess_dataset()

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    print("\n" + "=" * 60)
    print("           Classification Report (Test Set)")
    print("=" * 60)
    print(classification_report(y_test, y_pred, target_names=["Legitimate (0)", "Phishing (1)"], digits=4))

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    print("Confusion Matrix:")
    print(f"  [[TN={tn}, FP={fp}],")
    print(f"   [FN={fn}, TP={tp}]]")
    print(f"False Positive Rate: {fpr:.4f}")

    # Run spot tests on benchmark URLs
    print("\n" + "=" * 60)
    print("           Benchmark URL Inference Testing")
    print("=" * 60)
    test_urls = [
        ("https://www.google.com", "Legitimate"),
        ("https://www.microsoft.com/en-us/windows", "Legitimate"),
        ("https://en.wikipedia.org/wiki/Phishing", "Legitimate"),
        ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", "Legitimate"),
        ("http://paypal-security-update-center.com/login.php?token=92837482", "Phishing"),
        ("http://micros0ft-account-protection.live-support.net/auth/verify.aspx", "Phishing"),
        ("http://apple-id-suspended-security.icl0ud-recovery.info/sign-in", "Phishing"),
        ("http://192.168.1.100:8080/banking/account-validation.php", "Phishing")
    ]

    for url, expected in test_urls:
        features_df = extract_url_features_batch([url])
        prob = float(model.predict_proba(features_df)[0][1])
        pred_label = "Phishing" if prob >= 0.5 else "Legitimate"
        risk_score = round(prob * 100, 1)
        match_icon = "✓" if pred_label == expected else "✗"
        print(f"[{match_icon}] Expected: {expected:<10} | Predicted: {pred_label:<10} (Risk: {risk_score:>5}%) | URL: {url[:60]}")


if __name__ == "__main__":
    evaluate_saved_model()

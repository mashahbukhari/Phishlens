
import os
import joblib

from ml.preprocess import load_and_preprocess_dataset
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

MODEL_PATH = os.path.join(
    "backend", "models", "phishlens_model.joblib"
)


def evaluate(name, y_true, predictions):
    print(f"\n{name}")

    print(f"Accuracy:  {accuracy_score(y_true, predictions) * 100:.2f}%")
    print(f"Precision: {precision_score(y_true, predictions, zero_division=0) * 100:.2f}%")
    print(f"Recall:    {recall_score(y_true, predictions, zero_division=0) * 100:.2f}%")
    print(f"F1-score:  {f1_score(y_true, predictions, zero_division=0) * 100:.2f}%")

    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    print(f"TN={tn}, FP={fp}, FN={fn}, TP={tp}")


def main():

    print("[+] Preparing the same test dataset...")

    X_train, X_test, y_train, y_test, feature_names = (
        load_and_preprocess_dataset(force_recompute=True)
    )

    # Simple rule-based baseline
    baseline_predictions = (
        (X_test["has_ip"] == 1) |
        (X_test["has_at_symbol"] == 1) |
        (X_test["has_punycode"] == 1) |
        (X_test["has_userinfo"] == 1) |
        (X_test["has_embedded_url"] == 1) |
        (X_test["unusual_hostname_patterns"] == 1) |
        (X_test["suspicious_keywords_count"] >= 2)
    ).astype(int)

    # Load the already-trained LightGBM model
    print("\n[+] Loading existing LightGBM model...")

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            "Trained model not found. Check backend/models/."
        )

    model = joblib.load(MODEL_PATH)

    lightgbm_predictions = model.predict(X_test)

    # Display comparison
    print("\n========== BASELINE VS LIGHTGBM ==========")

    print(f"\nTest samples: {len(y_test)}")

    evaluate(
        "RULE-BASED BASELINE",
        y_test,
        baseline_predictions
    )

    evaluate(
        "LIGHTGBM MODEL",
        y_test,
        lightgbm_predictions
    )


if __name__ == "__main__":
    main()

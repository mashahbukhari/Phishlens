"""
PhishLens - Model Comparison Pipeline
Trains and compares Random Forest and LightGBM models on domain-separated test data.
Computes Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and False Positive Rate.
Identifies the best model for production deployment.
"""

from typing import Any, Dict
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from ml.preprocess import load_and_preprocess_dataset


def evaluate_classifier(name: str, model: Any, X_test: pd.DataFrame, y_test: pd.Series) -> Dict[str, Any]:
    """Computes comprehensive evaluation metrics on unseen domain test data."""
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    auc = roc_auc_score(y_test, y_prob) if y_prob is not None else 0.0

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()

    # False Positive Rate: FP / (FP + TN)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    # False Negative Rate: FN / (FN + TP)
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "model_name": name,
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1_score": f1,
        "roc_auc": auc,
        "fpr": fpr,
        "fnr": fnr,
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp)
        }
    }


def run_model_comparison() -> Dict[str, Any]:
    """Trains both Random Forest and LightGBM, evaluates and prints side-by-side comparison."""
    X_train, X_test, y_train, y_test, feature_names = load_and_preprocess_dataset()

    print("\n" + "=" * 65)
    print("        PhishLens - Machine Learning Model Comparison")
    print("=" * 65)

    # 1. Train Random Forest
    print("\n[+] Training Random Forest Classifier...")
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=16,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )
    rf.fit(X_train, y_train)
    rf_metrics = evaluate_classifier("Random Forest", rf, X_test, y_test)

    # 2. Train LightGBM
    print("[+] Training LightGBM Classifier...")
    lgbm = LGBMClassifier(
        n_estimators=150,
        learning_rate=0.08,
        num_leaves=31,
        max_depth=8,
        subsample=0.85,
        colsample_bytree=0.85,
        class_weight="balanced",
        random_state=42,
        verbose=-1
    )
    lgbm.fit(X_train, y_train)
    lgbm_metrics = evaluate_classifier("LightGBM", lgbm, X_test, y_test)

    # Comparison summary table
    print("\n" + "-" * 75)
    print(f"{'Metric':<25} | {'Random Forest':<20} | {'LightGBM':<20}")
    print("-" * 75)
    print(f"{'Accuracy':<25} | {rf_metrics['accuracy']:.4f}{'':<14} | {lgbm_metrics['accuracy']:.4f}")
    print(f"{'Precision':<25} | {rf_metrics['precision']:.4f}{'':<14} | {lgbm_metrics['precision']:.4f}")
    print(f"{'Recall':<25} | {rf_metrics['recall']:.4f}{'':<14} | {lgbm_metrics['recall']:.4f}")
    print(f"{'F1-Score':<25} | {rf_metrics['f1_score']:.4f}{'':<14} | {lgbm_metrics['f1_score']:.4f}")
    print(f"{'ROC AUC':<25} | {rf_metrics['roc_auc']:.4f}{'':<14} | {lgbm_metrics['roc_auc']:.4f}")
    print(f"{'False Positive Rate':<25} | {rf_metrics['fpr']:.4f}{'':<14} | {lgbm_metrics['fpr']:.4f}")
    print(f"{'False Negative Rate':<25} | {rf_metrics['fnr']:.4f}{'':<14} | {lgbm_metrics['fnr']:.4f}")
    print("-" * 75)
    print(f"{'True Negatives (TN)':<25} | {rf_metrics['confusion_matrix']['tn']:<20} | {lgbm_metrics['confusion_matrix']['tn']}")
    print(f"{'False Positives (FP)':<25} | {rf_metrics['confusion_matrix']['fp']:<20} | {lgbm_metrics['confusion_matrix']['fp']}")
    print(f"{'False Negatives (FN)':<25} | {rf_metrics['confusion_matrix']['fn']:<20} | {lgbm_metrics['confusion_matrix']['fn']}")
    print(f"{'True Positives (TP)':<25} | {rf_metrics['confusion_matrix']['tp']:<20} | {lgbm_metrics['confusion_matrix']['tp']}")
    print("-" * 75)

    # Determine best model
    # Priority: Higher F1-Score, lower FPR
    if lgbm_metrics["f1_score"] > rf_metrics["f1_score"] or (
        abs(lgbm_metrics["f1_score"] - rf_metrics["f1_score"]) < 0.005 and lgbm_metrics["fpr"] < rf_metrics["fpr"]
    ):
        winner = "LightGBM"
        best_model = lgbm
        best_metrics = lgbm_metrics
    else:
        winner = "Random Forest"
        best_model = rf
        best_metrics = rf_metrics

    print(f"\n[★] Selected Champion Model: {winner}")
    print(f"    Reason: Superior balance of F1-Score ({best_metrics['f1_score']:.4f}) and False Positive Rate ({best_metrics['fpr']:.4f}) on unseen domain evaluation.")

    return {
        "winner": winner,
        "best_model": best_model,
        "best_metrics": best_metrics,
        "rf_metrics": rf_metrics,
        "lgbm_metrics": lgbm_metrics,
        "rf_model": rf,
        "lgbm_model": lgbm,
        "feature_names": feature_names
    }


if __name__ == "__main__":
    run_model_comparison()

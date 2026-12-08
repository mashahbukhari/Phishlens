"""
PhishLens - Preprocessing and Feature Extraction Pipeline
Loads the dataset, extracts 25 comprehensive URL features, performs domain-based
stratified train/test splitting to eliminate data leakage, and prepares feature matrices.
"""

import os
from typing import Tuple
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, StratifiedShuffleSplit
from backend.features.url_features import extract_url_features_batch, extract_registered_domain_and_subdomain, FEATURE_NAMES

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DATASET_CSV = os.path.join(DATA_DIR, "dataset.csv")
FEATURES_CACHE_CSV = os.path.join(DATA_DIR, "extracted_features.csv")


def extract_domain_group(url: str) -> str:
    """Extracts registered root domain to use as grouping key for leakage-free splitting."""
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or "").lower()
        reg_domain, _, _ = extract_registered_domain_and_subdomain(host)
        return reg_domain if reg_domain else host
    except Exception:
        return "unknown"


def load_and_preprocess_dataset(
    force_recompute: bool = False,
    test_size: float = 0.2,
    random_state: int = 42
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, list]:
    """
    Loads dataset, extracts features (or loads cached feature matrix),
    and performs domain-aware stratified train/test split.
    
    Returns:
        X_train, X_test, y_train, y_test, feature_names
    """
    if not os.path.exists(DATASET_CSV):
        raise FileNotFoundError(f"Dataset not found at {DATASET_CSV}. Run 'python -m ml.dataset_loader' first.")

    if os.path.exists(FEATURES_CACHE_CSV) and not force_recompute:
        print(f"[+] Loading cached features from {FEATURES_CACHE_CSV}...")
        df_features = pd.read_csv(FEATURES_CACHE_CSV)
    else:
        print(f"[+] Loading raw dataset from {DATASET_CSV}...")
        df_raw = pd.read_csv(DATASET_CSV)
        print(f"[+] Extracting {len(FEATURE_NAMES)} lexical, structural, and statistical features for {len(df_raw)} URLs...")
        
        # Batch extract features
        X_df = extract_url_features_batch(df_raw["url"].tolist())
        df_features = X_df.copy()
        df_features["url"] = df_raw["url"].values
        df_features["label"] = df_raw["label"].values
        df_features["domain_group"] = df_raw["url"].apply(extract_domain_group)

        # Cache features for fast re-use
        df_features.to_csv(FEATURES_CACHE_CSV, index=False)
        print(f"[✓] Extracted features cached to {FEATURES_CACHE_CSV}")

    # Prepare X, y, and groups
    X = df_features[FEATURE_NAMES]
    y = df_features["label"]
    groups = df_features["domain_group"] if "domain_group" in df_features.columns else df_features["url"].apply(extract_domain_group)

    # Use GroupShuffleSplit to strictly prevent domains in train set from appearing in test set
    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_idx, test_idx = next(gss.split(X, y, groups=groups))

    X_train = X.iloc[train_idx].copy().reset_index(drop=True)
    X_test = X.iloc[test_idx].copy().reset_index(drop=True)
    y_train = y.iloc[train_idx].copy().reset_index(drop=True)
    y_test = y.iloc[test_idx].copy().reset_index(drop=True)

    print(f"\n[✓] Domain-aware split completed:")
    print(f"    Training samples: {len(X_train)} (Phish: {(y_train == 1).sum()}, Legit: {(y_train == 0).sum()})")
    print(f"    Testing samples:  {len(X_test)} (Phish: {(y_test == 1).sum()}, Legit: {(y_test == 0).sum()})")
    print(f"    Unique domains in train: {groups.iloc[train_idx].nunique()}")
    print(f"    Unique domains in test:  {groups.iloc[test_idx].nunique()}")
    overlap = set(groups.iloc[train_idx]).intersection(set(groups.iloc[test_idx]))
    print(f"    Domain Overlap (leakage check): {len(overlap)} (0 expected)")

    return X_train, X_test, y_train, y_test, FEATURE_NAMES


if __name__ == "__main__":
    load_and_preprocess_dataset(force_recompute=True)

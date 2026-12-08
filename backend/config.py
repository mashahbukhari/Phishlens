"""
PhishLens - Backend Configuration Settings
Defines server, security, and detection threshold configurations.
"""

import os

class Config:
    HOST = os.environ.get("PHISHLENS_HOST", "127.0.0.1")
    PORT = int(os.environ.get("PHISHLENS_PORT", 5000))
    DEBUG = os.environ.get("PHISHLENS_DEBUG", "False").lower() in ("true", "1")
    
    # Model Artifact Paths
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    MODEL_PATH = os.path.join(BASE_DIR, "models", "phishlens_model.joblib")
    METADATA_PATH = os.path.join(BASE_DIR, "models", "model_metadata.json")

    # Decision Thresholds (0 - 100 scale)
    THRESHOLD_LEGITIMATE_MAX = 39.0
    THRESHOLD_SUSPICIOUS_MAX = 69.0
    THRESHOLD_PHISHING_MIN = 70.0

    # API Security Limits
    MAX_URL_LENGTH = 4096
    ALLOWED_SCHEMES = {"http", "https", "ftp"}

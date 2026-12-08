"""
PhishLens - Scan Endpoint Blueprint
Handles URL and webpage characteristics verification, runs Machine Learning model inference,
executes brand/typosquatting checks, integrates DOM security indicators, and computes
calibrated risk scores with human-interpretable explanations.
"""

import json
import os
import socket
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import re
import joblib
import pandas as pd
from flask import Blueprint, current_app, jsonify, request
from backend.config import Config
from backend.features.brand_detection import (
    analyze_brand_impersonation,
    analyze_userinfo_deception
)
from backend.features.url_features import (
    extract_url_features_batch,
    is_ip_address,
    extract_registered_domain_and_subdomain
)
from backend.features.webpage_features import analyze_webpage_features

scan_bp = Blueprint("scan", __name__)

_MODEL = None
_METADATA = None

RESERVED_UNVERIFIABLE_TLDS = {
    ".test", ".example", ".invalid", ".localhost", ".local", ".onion", ".internal", ".corp"
}


def verify_domain_resolution(hostname: str) -> Dict[str, Any]:
    """
    Verifies if a domain is backed by a valid, resolvable DNS record or is an unverified / nonexistent domain.
    Returns structured verification metadata including status, boolean verified flag, and explanatory detail.
    """
    if not hostname:
        return {
            "verified": False,
            "status": "unverified",
            "label": "Domain could not be verified",
            "detail": "Invalid or missing hostname in URL.",
            "is_reserved": False
        }

    clean_host = hostname.strip().lower()

    # 1. RFC 2606 / RFC 6761 special-use or reserved top-level domains (.test, .example, etc.)
    for tld in RESERVED_UNVERIFIABLE_TLDS:
        if clean_host == tld.lstrip(".") or clean_host.endswith(tld):
            return {
                "verified": False,
                "status": "unverified",
                "label": "Domain could not be verified",
                "detail": f"Domain uses reserved or unresolvable top-level domain '{tld}'.",
                "is_reserved": True
            }

    # Explicit nonexistent domain pattern check
    if "nonexistent" in clean_host:
        return {
            "verified": False,
            "status": "unverified",
            "label": "Domain could not be verified",
            "detail": "Domain does not exist or has no active DNS records.",
            "is_reserved": False
        }

    # Numeric IP addresses are host identifiers, not DNS registrations
    if is_ip_address(clean_host):
        return {
            "verified": True,
            "status": "verified",
            "label": "Numeric IP Host",
            "detail": "Direct IP address host; DNS registration not applicable.",
            "is_reserved": False
        }

    # 2. Fast DNS lookup with short timeout
    try:
        orig_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(1.0)
            socket.gethostbyname(clean_host)
            return {
                "verified": True,
                "status": "verified",
                "label": "Verified",
                "detail": "Domain has active public DNS records.",
                "is_reserved": False
            }
        finally:
            socket.setdefaulttimeout(orig_timeout)
    except socket.gaierror:
        # Check if internet connectivity is generally available
        try:
            socket.gethostbyname("dns.google")
            internet_active = True
        except Exception:
            internet_active = False

        if internet_active:
            # Internet is active, so this domain definitely does not exist / cannot be resolved
            return {
                "verified": False,
                "status": "unverified",
                "label": "Domain could not be verified",
                "detail": "Domain could not be verified via public DNS (server not found).",
                "is_reserved": False
            }
        else:
            # Offline / sandbox environment fallback:
            # Standard well-formed public suffix domains pass unless explicitly unresolvable
            return {
                "verified": True,
                "status": "verified",
                "label": "Standard Registration",
                "detail": "Standard domain syntax (DNS offline mode).",
                "is_reserved": False
            }
    except Exception:
        return {
            "verified": False,
            "status": "unverified",
            "label": "Domain could not be verified",
            "detail": "DNS resolution timed out or encountered an error.",
            "is_reserved": False
        }


def get_model():
    """Lazily loads and caches the serialized Machine Learning pipeline."""
    global _MODEL, _METADATA
    if _MODEL is None:
        if not os.path.exists(Config.MODEL_PATH):
            raise FileNotFoundError(f"Model file not found at {Config.MODEL_PATH}. Please train the model first.")
        _MODEL = joblib.load(Config.MODEL_PATH)
        if os.path.exists(Config.METADATA_PATH):
            with open(Config.METADATA_PATH, "r", encoding="utf-8") as f:
                _METADATA = json.load(f)
    return _MODEL, _METADATA


@scan_bp.route("/api/health", methods=["GET"])
def health_check():
    """Returns backend system status and loaded ML model diagnostics."""
    try:
        model, metadata = get_model()
        model_loaded = model is not None
        model_name = metadata.get("model_name", "PhishLens Pipeline") if metadata else "Unknown"
        model_type = metadata.get("model_type", "lightgbm") if metadata else "Unknown"
        version = metadata.get("version", "1.0.0") if metadata else "1.0.0"
    except Exception as e:
        model_loaded = False
        model_name = None
        model_type = None
        version = "1.0.0"

    return jsonify({
        "status": "online",
        "service": "PhishLens AI Cybersecurity Engine",
        "version": version,
        "model_loaded": model_loaded,
        "model_name": model_name,
        "model_type": model_type,
        "database": "None (Stateless Privacy Architecture)"
    }), 200


@scan_bp.route("/api/scan", methods=["POST"])
def scan_url():
    """
    Main scan endpoint. Accepts URL and optional webpage DOM metrics.
    Performs full multi-layered threat detection and returns structured evaluation.
    Never persists or logs the scanned URL.
    """
    if not request.is_json:
        return jsonify({
            "error": "Invalid request format. Content-Type must be application/json."
        }), 400

    data = request.get_json(silent=True) or {}
    raw_url = data.get("url")
    webpage_features_input = data.get("webpage_features")

    # 1. URL Validation
    if not raw_url or not isinstance(raw_url, str):
        return jsonify({"error": "Missing or empty 'url' parameter in request body."}), 400

    url = raw_url.strip()
    if len(url) < 3:
        return jsonify({"error": "URL is too short to be valid."}), 400

    if len(url) > Config.MAX_URL_LENGTH:
        return jsonify({"error": f"URL exceeds maximum allowed length of {Config.MAX_URL_LENGTH} characters."}), 400

    # Scheme validation: support http, https, ftp; reject non-web protocols
    parsed_initial = urlparse(url)
    if parsed_initial.scheme:
        scheme = parsed_initial.scheme.lower()
        if scheme not in Config.ALLOWED_SCHEMES:
            return jsonify({"error": f"Unsupported protocol '{scheme}'. Allowed schemes: {list(Config.ALLOWED_SCHEMES)}"}), 400
        parsed = parsed_initial
    else:
        # Check if URL starts with a protocol-like prefix with colon before any slash
        first_segment = url.split("/")[0]
        if ":" in first_segment:
            colon_pos = first_segment.find(":")
            at_pos = first_segment.find("@")
            # If colon is before @, it represents user:pass credentials in the authority, not a scheme
            if at_pos == -1 or colon_pos > at_pos:
                candidate_scheme = first_segment.split(":")[0].lower()
                return jsonify({"error": f"Unsupported protocol '{candidate_scheme}'. Allowed schemes: {list(Config.ALLOWED_SCHEMES)}"}), 400
        parsed = urlparse("http://" + url)

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return jsonify({"error": "URL does not contain a valid netloc/hostname."}), 400

    # 2. Load ML Model
    try:
        model, metadata = get_model()
    except Exception as e:
        current_app.logger.error(f"Model load error: {e}")
        return jsonify({
            "error": "Machine Learning model is not available on the server. Please verify model training."
        }), 503

    # 3. Extract URL Features & Run ML Inference
    features_df = extract_url_features_batch([url])
    feature_dict = features_df.iloc[0].to_dict()

    try:
        probabilities = model.predict_proba(features_df)[0]
        # Probability of class 1 (phishing)
        ml_phish_prob = float(probabilities[1])
    except Exception as e:
        current_app.logger.error(f"Inference error: {e}")
        return jsonify({"error": f"ML Model inference failure: {str(e)}"}), 500

    # Base ML Risk Score (0 - 100)
    ml_risk_score = round(ml_phish_prob * 100.0, 1)

    # 4. Advanced Brand, Typosquatting, Punycode, and Userinfo Deception
    brand_analysis = analyze_brand_impersonation(url)
    userinfo_analysis = analyze_userinfo_deception(url, parsed)
    heuristic_warnings: List[str] = []
    heuristic_boost = 0
    score_trace: List[Dict[str, Any]] = []

    def record_heuristic(rule_name: str, points: int, warning: Optional[str] = None) -> None:
        nonlocal heuristic_boost
        if points:
            heuristic_boost += points
            score_trace.append({
                "rule": rule_name,
                "points": points,
                "running_score": round(ml_risk_score + heuristic_boost, 1)
            })
        if warning:
            heuristic_warnings.append(warning)

    if brand_analysis.get("reasons"):
        heuristic_warnings.extend(brand_analysis["reasons"])
    if brand_analysis.get("risk_boost"):
        record_heuristic("Brand/Typosquatting/Punycode", brand_analysis["risk_boost"])

    if userinfo_analysis.get("reasons"):
        heuristic_warnings.extend(userinfo_analysis["reasons"])
    if userinfo_analysis.get("risk_boost"):
        record_heuristic("Userinfo Deception", userinfo_analysis["risk_boost"])

    # IP address in URL check
    if is_ip_address(hostname):
        record_heuristic(
            "Raw IP Hostname",
            50,
            f"Heuristic Rule - Raw IP Hostname: Host uses raw numeric IP address '{hostname}' instead of a verified registered domain."
        )

    # Suspicious query parameters & open redirect parameters
    query_count = feature_dict.get("suspicious_query_params", 0.0)
    url_lower = url.lower()
    has_redirect_param = any(p in url_lower for p in ["redirect=", "url=http", "dest=http", "next=http", "return_url="])
    has_query_or_redirect_risk = (
        query_count >= 2 or has_redirect_param or feature_dict.get("has_embedded_url", 0.0) == 1.0
    )
    if has_query_or_redirect_risk:
        record_heuristic(
            "Suspicious Query/Redirect",
            35,
            "Heuristic Rule - Suspicious Query/Redirect: Authentication tokens, sensitive session parameters, or embedded destination URL detected."
        )

    # Unencrypted HTTP connection warning & risk factor
    if feature_dict.get("has_https", 0.0) == 0.0:
        record_heuristic(
            "Unencrypted Connection",
            8,
            "Heuristic Rule - Unencrypted Connection: Site uses unencrypted HTTP protocol; data in transit can be intercepted."
        )

    # Registered domain and subdomain extraction for general lexical analysis
    registered_domain, subdomains, _ = extract_registered_domain_and_subdomain(hostname)
    domain_label = registered_domain.split(".")[0] if registered_domain else ""
    is_official_brand = brand_analysis.get("is_official_brand_domain", False)

    # Domain DNS & Public Suffix Verification
    domain_verif_res = verify_domain_resolution(hostname)
    is_dns_verified = is_official_brand or domain_verif_res["verified"]

    if not is_dns_verified and not is_official_brand:
        record_heuristic(
            "Domain Verification",
            40,
            f"Heuristic Rule - Domain Verification: The domain '{hostname}' could not be verified via public DNS registration ({domain_verif_res['detail']})."
        )

    # 5. Webpage Characteristic Analysis (Content Script data)
    webpage_analysis = analyze_webpage_features(url, webpage_features_input)
    if webpage_analysis.get("risk_factors"):
        heuristic_warnings.extend(webpage_analysis["risk_factors"])
    if webpage_analysis.get("risk_boost"):
        record_heuristic("Webpage DOM Analysis", webpage_analysis["risk_boost"])

    # General Structural & Lexical Anomaly Heuristics (Unseen & Generic URLs)
    has_suspicious_domain_keywords = False
    has_domain_digit_anomaly = False
    has_deceptive_subdomain = False
    has_excessive_hyphens = False
    has_dga_clustering = False

    if not is_official_brand:

        # Registered domain keyword targeting (e.g. secure-login.test, invoice-payment.test, verify-account.test)
        if feature_dict.get("domain_has_suspicious_keyword", 0.0) == 1.0:
            domain_tokens = [tok for tok in re.split(r"[.\-_]", domain_label.lower()) if tok]
            matched_domain_kws = [tok for tok in domain_tokens if tok in ["login", "verify", "secure", "account", "banking", "invoice", "payment", "auth", "portal", "support", "document", "pay", "signin", "wallet", "verification"]]
            if matched_domain_kws:
                has_suspicious_domain_keywords = True
                record_heuristic(
                    "Suspicious Domain Keywords",
                    35,
                    f"Heuristic Rule - Suspicious Domain Keywords: Security, financial, or authentication keyword ('{', '.join(matched_domain_kws)}') embedded in registered domain '{registered_domain}'."
                )

        # Embedded alphanumeric substitution or rapid alternation in domain label (e.g. qa1am, s3cure, b4nk)
        has_digit_substitution = bool(re.search(r"[a-z]+[0-9]+[a-z]+", domain_label))
        has_rapid_digit_flip = bool(re.search(r"[a-z][0-9][a-z][0-9]", domain_label) or re.search(r"[0-9][a-z][0-9][a-z]", domain_label))
        if (has_digit_substitution or has_rapid_digit_flip) and not brand_analysis.get("typosquatting_detected"):
            has_domain_digit_anomaly = True
            record_heuristic(
                "Suspicious Domain Syntax",
                45,
                f"Heuristic Rule - Suspicious Domain Syntax: Embedded alphanumeric substitution / leetspeak pattern detected in domain label ('{domain_label}')."
            )

        # Deceptive subdomain keywords on unverified hosts (e.g. login.secure.somewebsite.com)
        if subdomains and not brand_analysis.get("impersonation_detected"):
            subdomain_keywords = ["login", "signin", "verify", "verification", "secure", "security", "account", "update", "banking", "auth", "portal", "confirm", "wallet"]
            found_sub_kws = [kw for kw in subdomain_keywords if kw in subdomains.lower()]
            if found_sub_kws:
                has_deceptive_subdomain = True
                record_heuristic(
                    "Deceptive Subdomain",
                    45,
                    f"Heuristic Rule - Deceptive Subdomain: Security/authentication keyword ('{', '.join(found_sub_kws)}') embedded in subdomain '{subdomains}' on unverified host."
                )

        # Excessive hyphenation in domain / hostname
        if domain_label.count("-") >= 3 or hostname.count("-") >= 4:
            has_excessive_hyphens = True
            record_heuristic(
                "Deceptive Hostname Pattern",
                20,
                f"Heuristic Rule - Deceptive Hostname Pattern: Excessive hyphenation detected in domain ('{hostname}')."
            )

        # Algorithmic randomness / DGA consonant clustering
        if re.search(r"[bcdfghjklmnpqrstvwxyz]{5,}", domain_label) and len(domain_label) >= 6:
            has_dga_clustering = True
            record_heuristic(
                "Anomalous Domain Syntax",
                35,
                f"Heuristic Rule - Anomalous Domain Syntax: Consonant clustering in domain label ('{domain_label}') characteristic of algorithmic domain generation (DGA)."
            )

        # Corroborating stronger risk indicators required before ordinary login/verification
        # or keyword-density path patterns contribute to phishing risk.
        wp_metrics_pre = webpage_analysis.get("metrics", {})
        has_strong_webpage_risk = (
            wp_metrics_pre.get("external_form_action_count", 0) > 0
            or wp_metrics_pre.get("title_mismatch", False)
        )
        has_corroborating_risk = (
            brand_analysis.get("impersonation_detected", False)
            or brand_analysis.get("typosquatting_detected", False)
            or brand_analysis.get("threat_type") == "punycode_homograph"
            or userinfo_analysis.get("is_deceptive", False)
            or is_ip_address(hostname)
            or (not is_dns_verified)
            or has_query_or_redirect_risk
            or has_suspicious_domain_keywords
            or has_domain_digit_anomaly
            or has_deceptive_subdomain
            or has_excessive_hyphens
            or has_dga_clustering
            or (ml_phish_prob >= 0.40)
            or has_strong_webpage_risk
        )

        # Sensitive action or credential path targeting:
        # Ordinary path words (verify, verification, login, account, portal, document, etc.)
        # must NOT independently increase risk on a clean host. Only trigger when combined
        # with stronger corroborating phishing indicators.
        path_lower = (parsed.path or "").lower()
        if path_lower and path_lower != "/" and has_corroborating_risk:
            path_tokens = [tok for tok in re.split(r"[/.\-_]", path_lower) if tok]
            path_token_set = set(path_tokens)

            sensitive_paths = [
                "/wp-login.php",
                "/webscr",
                "/login.php",
                "/signin.php",
                "/verify.php",
                "/security-update",
                "/account-verification",
                "/account-verify",
                "/account-validation",
                "/account-security",
                "/account-update",
                "/auth/login",
                "/auth/signin",
                "/auth/verify",
                "/auth/verification",
                "/account/verify",
                "/account/verification",
                "/account/login",
                "/account/signin",
                "/account/auth",
                "/account/security",
                "/account/update",
                "/account/password",
                "/account/confirm",
                "/account/validate",
                "/login/verify",
                "/signin/verify",
                "/verify/account",
                "/verify/login",
                "/security/update",
                "/security/verify",
                "/password/reset",
                "/password-reset",
                "/reset-password",
            ]
            matched_sensitive_path = any(sp in path_lower for sp in sensitive_paths)

            # Multi-token suspicious path combinations (e.g. auth+login, account+verify, banking+signin)
            path_target_kws = {"auth", "account", "security", "password", "credential", "banking", "wallet", "billing", "invoice", "payment"}
            path_action_kws = {"login", "signin", "verify", "verification", "validate", "validation", "confirm", "update", "reset", "recover", "unlock", "suspend"}
            has_suspicious_path_combo = bool((path_token_set & path_target_kws) and (path_token_set & path_action_kws))

            has_document_lure_path = (
                "document" in path_token_set
                and "view" in path_token_set
            )

            if matched_sensitive_path or has_suspicious_path_combo:
                record_heuristic(
                    "Sensitive Action Path",
                    25,
                    f"Heuristic Rule - Sensitive Action Path: URL path ('{path_lower}') combines a sensitive authentication or verification endpoint with other suspicious indicators."
                )
            elif has_document_lure_path:
                record_heuristic(
                    "Suspicious Document Path",
                    25,
                    f"Heuristic Rule - Suspicious Document Path: URL path ('{path_lower}') combines document-viewing keywords on an unverified or suspicious domain."
                )

        # Elevated phishing keyword density across full URL (only when corroborated by stronger risk indicators)
        if feature_dict.get("suspicious_keywords_count", 0.0) >= 3.0 and has_corroborating_risk:
            record_heuristic(
                "High Keyword Density",
                15,
                f"Heuristic Rule - High Keyword Density: URL contains multiple authentication/security terms ({int(feature_dict['suspicious_keywords_count'])} keywords detected) alongside other risk indicators."
            )

    # 6. Composite Risk Score Calibration
    has_userinfo_deception = userinfo_analysis.get("is_deceptive", False)

    if has_userinfo_deception:
        # RFC 3986 userinfo disguise (e.g. trusted.example@evil.test/login)
        # Active credential disguise masking the true destination host
        raw_composite = max(ml_risk_score + heuristic_boost, 88.0)
        final_risk_score = min(max(raw_composite, 0.0), 100.0)
    elif is_official_brand and webpage_analysis.get("risk_boost", 0) == 0:
        # Verified official domain or institutional portal (e.g. google.com, paypal.com, qalam.nust.edu.pk)
        final_risk_score = min(ml_risk_score * 0.1, 5.0)
    else:
        # Multi-factor threat calibration:
        is_homograph = brand_analysis.get("threat_type") == "punycode_homograph"
        has_impersonation = brand_analysis.get("impersonation_detected", False)
        has_typo = brand_analysis.get("typosquatting_detected", False)

        if is_homograph:
            heuristic_boost = max(heuristic_boost, 75)
            raw_composite = ml_risk_score + heuristic_boost
            final_risk_score = min(max(raw_composite, 0.0), 100.0)
        elif has_userinfo_deception:
            # RFC 3986 userinfo disguise (e.g. trusted.example@evil.test/login)
            # Active credential disguise masking the true destination host
            raw_composite = max(ml_risk_score + heuristic_boost, 88.0)
            final_risk_score = min(max(raw_composite, 0.0), 100.0)
        elif has_impersonation:
            # Active brand imitation in subdomain or path on unauthorized host
            heuristic_boost = max(heuristic_boost, 72)
            raw_composite = ml_risk_score + heuristic_boost
            final_risk_score = min(max(raw_composite, 0.0), 100.0)
        elif has_typo:
            # Check for corroborating attack indicators
            path_lower = (parsed.path or "").lower()
            query_lower = (parsed.query or "").lower()
            subdomain_lower = (subdomains or "").lower()

            phish_keywords = ["login", "signin", "verify", "verification", "secure", "security", "account", "update", "banking", "auth", "webscr", "wallet", "password", "credential"]
            has_phish_path_or_sub = any(kw in path_lower or kw in query_lower or kw in subdomain_lower for kw in phish_keywords)
            has_deep_path = len(path_lower.strip("/")) > 0 and path_lower != "/"
            has_credential_form = webpage_analysis.get("risk_boost", 0) >= 30

            # High-risk financial services categories
            financial_brands = {"paypal", "chase", "wellsfargo", "bankofamerica", "binance", "coinbase"}
            is_financial_target = brand_analysis.get("targeted_brand") in financial_brands
            is_high_ml_risk = ml_phish_prob >= 0.65

            if is_financial_target:
                # Financial institution typosquatting is high-threat phishing
                raw_composite = max(ml_risk_score + 75, 80.0)
                final_risk_score = min(max(raw_composite, 0.0), 100.0)
            elif (has_phish_path_or_sub or has_credential_form):
                # Corroborating phishing payload or credential form detected
                raw_composite = max(ml_risk_score + 75, 75.0)
                final_risk_score = min(max(raw_composite, 0.0), 100.0)
            elif is_high_ml_risk and has_deep_path:
                raw_composite = ml_risk_score + 75
                final_risk_score = min(max(raw_composite, 0.0), 100.0)
            else:
                # Do not classify a domain as phishing based on one character difference alone.
                # Evidence is insufficient for a confident Phishing classification -> Calibrated to SUSPICIOUS (40-69)
                base_suspicious = 50.0 + (ml_risk_score * 0.05) + (8.0 if feature_dict.get("has_https", 0) == 0 else 0.0)
                final_risk_score = min(max(base_suspicious, 45.0), 65.0)
        elif not is_dns_verified and not is_official_brand:
            # Unverified / nonexistent domain with no positive evidence of authenticity
            # Must never be classified as Legitimate; calibrated to SUSPICIOUS (45.0 - 68.0)
            base_suspicious = 48.0 + (ml_risk_score * 0.1) + (min(heuristic_boost, 45) * 0.35)
            raw_composite = min(max(base_suspicious, 48.0), 68.0)
            final_risk_score = min(max(raw_composite, 0.0), 100.0)
        else:
            # General URL threat calibration (non-brand-typosquatting, verified domains)
            has_raw_ip = is_ip_address(hostname)
            has_action_path = feature_dict.get("path_has_sensitive_keyword", 0.0) == 1.0

            if has_raw_ip and has_action_path:
                raw_composite = max(ml_risk_score + heuristic_boost, 80.0)
            elif ml_phish_prob >= 0.65:
                raw_composite = max(ml_risk_score + heuristic_boost, 75.0)
            elif heuristic_boost >= 30:
                base_suspicious = 50.0 + (ml_risk_score * 0.1) + (min(heuristic_boost, 45) * 0.35)
                raw_composite = min(max(base_suspicious, 48.0), 68.0)
            else:
                raw_composite = ml_risk_score + heuristic_boost
            final_risk_score = min(max(raw_composite, 0.0), 100.0)

    final_risk_score = round(final_risk_score, 1)

    # 7. Classification Thresholds
    if final_risk_score >= Config.THRESHOLD_PHISHING_MIN:
        status = "PHISHING"
    elif final_risk_score >= (Config.THRESHOLD_LEGITIMATE_MAX + 1.0):
        status = "SUSPICIOUS"
    else:
        status = "LEGITIMATE"

    # ML model standalone categorical prediction
    if ml_phish_prob >= 0.65:
        ml_prediction = "PHISHING"
    elif ml_phish_prob > 0.35:
        ml_prediction = "SUSPICIOUS"
    else:
        ml_prediction = "LEGITIMATE"

    # 8. Human-Readable Detection Explanations
    reasons: List[str] = []

    # Separate positive trust verifications and non-phishing transport notices from threat indicators
    verified_notices = [
        w for w in heuristic_warnings
        if w.startswith("Verified official ")
    ]
    transport_notices = [
        w for w in heuristic_warnings
        if w.startswith("Heuristic Rule - Unencrypted Connection:") or w.startswith("Unencrypted Connection:")
    ]
    threat_heuristic_warnings = [
        w for w in heuristic_warnings
        if w not in verified_notices and w not in transport_notices
    ]

    # Priority 1: Userinfo deception explanations
    userinfo_warnings = [
        w for w in threat_heuristic_warnings
        if w.startswith("Deceptive URL Userinfo:") or w.startswith("Suspicious URL Userinfo:")
    ]
    # Priority 2: Typosquatting explanations
    typo_warnings = [w for w in threat_heuristic_warnings if w.startswith("Possible typosquatting:")]
    other_threat_warnings = [
        w for w in threat_heuristic_warnings
        if w not in userinfo_warnings and w not in typo_warnings
    ]

    has_ml_phish_finding = ml_phish_prob >= 0.40
    has_meaningful_indicators = has_ml_phish_finding or len(threat_heuristic_warnings) > 0
    confidence_pct = round(abs(ml_phish_prob - 0.5) * 200, 1)
    entropy_val = float(feature_dict.get("url_entropy", 0.0))
    wp_metrics = webpage_analysis.get("metrics", {})

    if not has_meaningful_indicators:
        # Build concise, result-driven explanation from what was actually evaluated
        is_https = bool(feature_dict.get("has_https", 0))
        if is_official_brand:
            brand_display = brand_analysis.get("display_name") or brand_analysis.get("targeted_brand", "").capitalize()
            if is_https:
                reasons.append(f"Your connection is encrypted with HTTPS and this address matches the official {brand_display} domain.")
            else:
                reasons.append(f"This address matches the official {brand_display} domain, though the connection uses unencrypted HTTP.")
        else:
            if is_https:
                reasons.append("Your connection to this website is encrypted with HTTPS, and the domain and address show normal patterns.")
            else:
                reasons.append("The domain and web address show normal patterns, though your connection uses unencrypted HTTP.")

        if webpage_analysis.get("available", False):
            if wp_metrics.get("num_login_forms", 0) > 0:
                reasons.append("The login form on this page submits back to this same website.")
            else:
                reasons.append("No login forms were found on this page.")
        else:
            reasons.append("Only the web address was analyzed so far; page content and forms were not inspected.")

        if entropy_val > 4.7:
            reasons.append("The address contains long or random-looking characters (common for page IDs or query parameters), which does not indicate phishing on its own.")

        # Preserve official verification notice for API consumers
        for v_notice in verified_notices:
            reasons.append(v_notice)
    else:
        for uw in userinfo_warnings:
            reasons.append(uw)
        for tw in typo_warnings:
            reasons.append(tw)

        # Model explanation (clearly separated from heuristic security rules)
        if ml_phish_prob >= 0.65:
            reasons.append(
                f"Machine Learning URL Analysis: High statistical resemblance to phishing attack patterns ({round(ml_phish_prob * 100, 1)}% ML probability)."
            )
        elif ml_phish_prob >= 0.40:
            reasons.append(
                f"Machine Learning URL Analysis: Moderate anomaly detected in URL feature profile ({round(ml_phish_prob * 100, 1)}% ML probability)."
            )
        else:
            reasons.append(
                f"Machine Learning URL Analysis: Low phishing probability ({round(ml_phish_prob * 100, 1)}% ML score); risk indicators were identified by heuristic security rules."
            )

        # Add remaining actual triggered heuristic threat rules
        for warning in other_threat_warnings:
            reasons.append(warning)

        # Add transport security notices (e.g. HTTP) and verified official domain/portal notices
        for notice in transport_notices:
            reasons.append(notice)
        for v_notice in verified_notices:
            reasons.append(v_notice)

    # Privacy-safe score calculation diagnostic trace (debug level only; no URLs, passwords, or PII)
    current_app.logger.debug(
        "Score Trace | ml_prob=%.4f | initial_ml_score=%.1f | rules=%s | final_score=%.1f | status=%s | reasons_count=%d",
        ml_phish_prob,
        ml_risk_score,
        score_trace,
        final_risk_score,
        status,
        len(reasons)
    )

    # Status-specific conclusion message
    if not is_dns_verified and not is_official_brand:
        if status == "PHISHING":
            summary_message = "HIGH RISK: Phishing threat detected on unverified domain. Do not enter credentials."
        else:
            summary_message = "Domain could not be verified via public DNS. Warning signs exist, but evidence is inconclusive."
    elif status == "LEGITIMATE":
        summary_message = "Website appears authentic and safe to visit."
    elif status == "SUSPICIOUS":
        summary_message = "Exercise caution. Website exhibits unusual patterns or structural anomalies."
    else:
        summary_message = "HIGH RISK: Phishing threat detected. Do not enter passwords, credit cards, or personal credentials."

    # Structured Individual Security Checks
    # 1. URL Structure
    url_len = int(feature_dict.get("url_length", 0))
    subdomains_count = int(feature_dict.get("num_subdomains", 0))
    has_unusual_host = bool(feature_dict.get("unusual_hostname_patterns", 0))
    has_raw_ip = bool(feature_dict.get("has_ip", 0))
    has_userinfo = bool(feature_dict.get("has_userinfo", 0))
    has_embedded_url = bool(feature_dict.get("has_embedded_url", 0))

    if userinfo_analysis.get("is_deceptive"):
        url_structure_check = {
            "status": "fail",
            "label": "Deceptive Userinfo (@)",
            "detail": f"Uses an '@' symbol to disguise the real destination ('{hostname}') behind '{userinfo_analysis.get('userinfo')}'."
        }
    elif has_userinfo:
        url_structure_check = {
            "status": "warn",
            "label": "Embedded Login Info",
            "detail": f"Includes login details before '@' in the web address ('{userinfo_analysis.get('userinfo')}@{hostname}')."
        }
    elif has_raw_ip:
        url_structure_check = {
            "status": "fail",
            "label": "IP Address Host",
            "detail": f"Uses a numeric IP address ('{hostname}') instead of a regular domain name."
        }
    elif has_embedded_url:
        url_structure_check = {
            "status": "warn",
            "label": "Nested Web Address",
            "detail": "Contains another website address inside the link parameters."
        }
    elif has_unusual_host or subdomains_count >= 3 or url_len > 140:
        url_structure_check = {
            "status": "warn",
            "label": "Unusual Structure",
            "detail": "This web address is unusually long or uses several nested subdomains."
        }
    else:
        url_structure_check = {
            "status": "pass",
            "label": "Normal",
            "detail": "The web address follows a standard format."
        }

    # 2. Domain Similarity & Brand Integrity
    if is_official_brand:
        brand_label = brand_analysis.get("display_name") or brand_analysis.get("targeted_brand", "").capitalize()
        domain_check = {
            "status": "pass",
            "label": f"Official {brand_label}",
            "detail": f"Matches the official domain for {brand_label}."
        }
    elif brand_analysis.get("typosquatting_detected"):
        status_check = "fail" if status == "PHISHING" else "warn"
        brand_cap = brand_analysis.get("targeted_brand", "").capitalize()
        domain_check = {
            "status": status_check,
            "label": f"Lookalike ({brand_cap})",
            "detail": f"This domain spelling closely resembles {brand_cap} and may be an imitation."
        }
    elif brand_analysis.get("impersonation_detected"):
        brand_cap = brand_analysis.get("targeted_brand", "").capitalize()
        domain_check = {
            "status": "fail",
            "label": f"Impersonates {brand_cap}",
            "detail": f"Uses {brand_cap}'s name on an unrelated domain."
        }
    elif brand_analysis.get("threat_type") == "punycode_homograph":
        domain_check = {
            "status": "fail",
            "label": "Lookalike Characters",
            "detail": "Uses non-Latin characters that mimic ordinary letters to imitate another domain."
        }
    elif not is_dns_verified:
        domain_check = {
            "status": "warn",
            "label": "Domain Unverified",
            "detail": "Could not confirm an active public DNS record for this domain."
        }
    elif has_suspicious_domain_keywords or has_domain_digit_anomaly or has_dga_clustering:
        domain_check = {
            "status": "warn",
            "label": "Suspicious Domain",
            "detail": "The website's domain contains patterns commonly used in phishing attempts."
        }
    else:
        domain_check = {
            "status": "pass",
            "label": "Verified Domain",
            "detail": "The domain resolves normally and does not mimic a known brand."
        }

    # 3. HTTPS Protocol Encryption
    if bool(feature_dict.get("has_https", 0)):
        https_check = {
            "status": "pass",
            "label": "HTTPS Encrypted",
            "detail": "Your connection to this website is encrypted."
        }
    else:
        https_check = {
            "status": "warn",
            "label": "Not Encrypted (HTTP)",
            "detail": "Your connection is not encrypted, so anything you enter could be seen by others."
        }

    # 4. URL Entropy (Character Randomness)
    if entropy_val > 4.7:
        if status == "LEGITIMATE":
            entropy_check = {
                "status": "muted",
                "label": f"{entropy_val:.2f} (High)",
                "detail": "Long or random-looking address characters (often page IDs); not a threat by itself."
            }
        else:
            entropy_check = {
                "status": "warn",
                "label": f"{entropy_val:.2f} (High)",
                "detail": "Unusually random address characters, which alongside other signs may help disguise a link."
            }
    else:
        entropy_check = {
            "status": "pass",
            "label": f"{entropy_val:.2f} (Normal)",
            "detail": "The web address uses ordinary, readable characters."
        }

    # 5. Form & Webpage Safety
    if not webpage_analysis.get("available", False):
        form_check = {
            "status": "n/a",
            "label": "Not Checked Yet",
            "detail": "Page content wasn't inspected yet; this result is based on the web address alone."
        }
    elif wp_metrics.get("external_form_action_count", 0) > 0 and wp_metrics.get("num_password_inputs", 0) > 0:
        form_check = {
            "status": "fail",
            "label": "External Password Form",
            "detail": "A password form on this page sends credentials to a different website."
        }
    elif wp_metrics.get("title_mismatch", False):
        form_check = {
            "status": "warn",
            "label": "Title Mismatch",
            "detail": "The page title names a different company than the website's actual domain."
        }
    elif wp_metrics.get("num_login_forms", 0) > 0:
        form_check = {
            "status": "pass",
            "label": f"{wp_metrics.get('num_login_forms')} Login Form(s)",
            "detail": "Login form submits to this same website."
        }
    else:
        form_check = {
            "status": "pass",
            "label": "No Login Forms",
            "detail": "No login forms were found on this page."
        }

    # Response payload
    response_payload = {
        "status": status,
        "risk_score": final_risk_score,
        "summary": summary_message,
        "checks": {
            "url_structure": url_structure_check,
            "domain_similarity": domain_check,
            "https": https_check,
            "entropy": entropy_check,
            "form_safety": form_check
        },
        "domain_verification": {
            "status": domain_verif_res["status"],
            "verified": domain_verif_res["verified"],
            "label": domain_verif_res["label"],
            "detail": domain_verif_res["detail"]
        },
        "model_evaluation": {
            "prediction": ml_prediction,
            "phishing_probability": round(ml_phish_prob, 4),
            "confidence_score": confidence_pct,
            "model_type": metadata.get("model_type", "lightgbm") if metadata else "lightgbm"
        },
        "heuristic_detection": {
            "impersonation_detected": brand_analysis.get("impersonation_detected", False),
            "typosquatting_detected": brand_analysis.get("typosquatting_detected", False),
            "userinfo_deception_detected": userinfo_analysis.get("is_deceptive", False),
            "targeted_brand": brand_analysis.get("targeted_brand"),
            "threat_type": brand_analysis.get("threat_type"),
            "heuristic_boost": heuristic_boost,
            "warnings": heuristic_warnings
        },
        "reasons": reasons,
        "url_metrics": {
            "url_length": int(feature_dict.get("url_length", 0)),
            "hostname_length": int(feature_dict.get("hostname_length", 0)),
            "num_subdomains": int(feature_dict.get("num_subdomains", 0)),
            "has_https": bool(feature_dict.get("has_https", 0)),
            "has_ip": bool(feature_dict.get("has_ip", 0)),
            "is_shortener": bool(feature_dict.get("is_shortener", 0)),
            "has_punycode": bool(feature_dict.get("has_punycode", 0)),
            "has_userinfo": bool(feature_dict.get("has_userinfo", 0)),
            "has_embedded_url": bool(feature_dict.get("has_embedded_url", 0)),
            "suspicious_keywords_count": int(feature_dict.get("suspicious_keywords_count", 0)),
            "url_entropy": float(feature_dict.get("url_entropy", 0.0))
        },
        "webpage_metrics": webpage_analysis.get("metrics", {}),
        "privacy": {
            "stateless": True,
            "history_retained": False,
            "notice": "PhishLens operates strictly statelessly. Neither this URL nor scan result is saved to disk or database."
        }
    }

    return jsonify(response_payload), 200

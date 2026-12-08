"""
PhishLens - Webpage Characteristics Analysis Pipeline
Processes client-extracted DOM metrics from the extension content script.
Extracts security risk factors (e.g. credential harvesting, external form submissions,
title-domain mismatches) without ever capturing user inputs or private data.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from backend.features.url_features import extract_registered_domain_and_subdomain


def analyze_webpage_features(url: str, webpage_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Analyzes safe DOM characteristics received from the browser content script.
    
    Expected webpage_data structure:
    {
        "num_login_forms": int,
        "num_password_inputs": int,
        "num_external_links": int,
        "num_hidden_inputs": int,
        "page_title": str,
        "external_form_action_count": int,
        "has_suspicious_redirects": bool
    }
    """
    if not webpage_data or not isinstance(webpage_data, dict):
        return {
            "available": False,
            "risk_boost": 0,
            "risk_factors": [],
            "metrics": {
                "num_login_forms": 0,
                "num_password_inputs": 0,
                "num_external_links": 0,
                "num_hidden_inputs": 0,
                "external_form_action_count": 0,
                "has_suspicious_redirects": False,
                "title_mismatch": False
            }
        }

    num_login_forms = int(webpage_data.get("num_login_forms", 0))
    num_password_inputs = int(webpage_data.get("num_password_inputs", 0))
    num_external_links = int(webpage_data.get("num_external_links", 0))
    num_hidden_inputs = int(webpage_data.get("num_hidden_inputs", 0))
    external_form_action_count = int(webpage_data.get("external_form_action_count", 0))
    has_suspicious_redirects = bool(webpage_data.get("has_suspicious_redirects", False))
    page_title = str(webpage_data.get("page_title", "")).strip().lower()

    risk_boost = 0
    risk_factors: List[str] = []

    # 1. External form submissions: Forms sending submitted credentials to an external host
    if external_form_action_count > 0:
        if num_password_inputs > 0:
            risk_boost += 60
            risk_factors.append(
                f"Severe Security Alert: {external_form_action_count} form(s) containing password fields submit credentials to an external third-party domain!"
            )
        else:
            risk_boost += 20
            risk_factors.append(
                f"{external_form_action_count} form(s) submit user input to external domains."
            )

    # 2. Suspicious redirect detected during client load
    if has_suspicious_redirects:
        risk_boost += 18
        risk_factors.append("Unexpected client-side redirection sequence detected during page loading.")

    # 3. Excessive hidden inputs combined with login forms
    if num_login_forms > 0 and num_hidden_inputs > 8:
        risk_boost += 10
        risk_factors.append(f"Abnormally high count of hidden input fields ({num_hidden_inputs}) found inside login form.")

    # 4. Title and Domain Mismatch Analysis
    # If the page title asserts a major institutional/service identity while the domain is completely unrelated
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = (parsed.hostname or "").lower()
    registered_domain, _, _ = extract_registered_domain_and_subdomain(hostname)

    common_brand_titles = {
        "paypal": ["paypal"],
        "microsoft": ["microsoft", "office 365", "outlook", "onedrive", "azure"],
        "google": ["google", "gmail", "youtube", "google drive"],
        "apple": ["apple", "icloud", "apple id"],
        "amazon": ["amazon", "prime video", "aws"],
        "netflix": ["netflix"],
        "facebook": ["facebook", "meta"],
        "instagram": ["instagram"],
        "chase": ["chase online", "jpmorgan chase"],
        "wellsfargo": ["wells fargo"],
        "bankofamerica": ["bank of america"],
        "binance": ["binance"],
        "coinbase": ["coinbase"]
    }

    title_mismatch = False
    for brand, title_keywords in common_brand_titles.items():
        if any(kw in page_title for kw in title_keywords):
            # Page title claims to be this brand
            # Check if domain matches
            if brand not in registered_domain:
                title_mismatch = True
                risk_boost += 25
                risk_factors.append(
                    f"Identity Mismatch: Page title claims to be '{brand.capitalize()}', but domain is '{registered_domain}'."
                )
                break

    return {
        "available": True,
        "risk_boost": min(risk_boost, 75),
        "risk_factors": risk_factors,
        "metrics": {
            "num_login_forms": num_login_forms,
            "num_password_inputs": num_password_inputs,
            "num_external_links": num_external_links,
            "num_hidden_inputs": num_hidden_inputs,
            "external_form_action_count": external_form_action_count,
            "has_suspicious_redirects": has_suspicious_redirects,
            "title_mismatch": title_mismatch
        }
    }

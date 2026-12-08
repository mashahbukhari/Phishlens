"""
PhishLens - Advanced Phishing Detection: Typosquatting, Brand Impersonation, and Punycode
Analyzes domain structures against protected brand targets using Levenshtein distance,
homoglyph/leetspeak mappings, and punycode decoders.
"""

import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse
from backend.features.url_features import extract_registered_domain_and_subdomain

# Configurable dictionary of monitored enterprise brands and their official domains
# Typosquatting and impersonation are detected purely algorithmically (homoglyphs and edit distance), not via hardcoded lists.
PROTECTED_BRANDS: Dict[str, Dict[str, Any]] = {
    "google": {"official_domains": {"google.com", "google.co.uk", "google.ca", "gmail.com", "youtube.com"}},
    "microsoft": {"official_domains": {"microsoft.com", "live.com", "office.com", "outlook.com", "azure.com", "bing.com", "msn.com"}},
    "apple": {"official_domains": {"apple.com", "icloud.com"}},
    "paypal": {"official_domains": {"paypal.com", "paypal.me"}},
    "amazon": {"official_domains": {"amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com"}},
    "netflix": {"official_domains": {"netflix.com"}},
    "facebook": {"official_domains": {"facebook.com", "fb.com", "meta.com"}},
    "instagram": {"official_domains": {"instagram.com"}},
    "chase": {"official_domains": {"chase.com"}},
    "wellsfargo": {"official_domains": {"wellsfargo.com"}},
    "bankofamerica": {"official_domains": {"bankofamerica.com"}},
    "binance": {"official_domains": {"binance.com"}},
    "coinbase": {"official_domains": {"coinbase.com"}},
    "steam": {"official_domains": {"steampowered.com", "steamcommunity.com"}},
    "dropbox": {"official_domains": {"dropbox.com"}},
    "linkedin": {"official_domains": {"linkedin.com"}},
    "twitter": {"official_domains": {"twitter.com", "x.com"}},
    "yahoo": {"official_domains": {"yahoo.com"}},
    "ebay": {"official_domains": {"ebay.com"}},
    "adobe": {"official_domains": {"adobe.com"}},
    "github": {"official_domains": {"github.com"}},
    "qalam": {
        "official_domains": {"qalam.com", "qalam.org"},
        "official_hosts": {"qalam.nust.edu.pk", "www.qalam.nust.edu.pk"},
        "institutional_domains": {"nust.edu.pk"},
        "display_name": "Qalam"
    },
}

# Homoglyph / Leetspeak character mapping table
HOMOGLYPH_MAP = {
    "0": "o",
    "1": "l",
    "i": "l",
    "!": "i",
    "|": "l",
    "@": "a",
    "5": "s",
    "$": "s",
    "3": "e",
    "4": "a",
    "8": "b",
    "vv": "w",
    "rn": "m",
    "cl": "d",
    "cj": "g",
}

# Cyrillic / Greek confusable characters commonly used in Punycode homograph attacks
CONFUSABLE_UNICODE = {
    "\u0430": "a",  # Cyrillic small letter a
    "\u0441": "c",  # Cyrillic small letter es
    "\u0435": "e",  # Cyrillic small letter ie
    "\u0456": "i",  # Cyrillic small letter byelorussian-ukrainian i
    "\u0458": "j",  # Cyrillic small letter je
    "\u043e": "o",  # Cyrillic small letter o
    "\u0440": "p",  # Cyrillic small letter er
    "\u0455": "s",  # Cyrillic small letter dze
    "\u0443": "y",  # Cyrillic small letter u
    "\u0445": "x",  # Cyrillic small letter ha
    "\u03bf": "o",  # Greek small letter omicron
    "\u03c1": "p",  # Greek small letter rho
}


def compute_levenshtein_distance(s1: str, s2: str) -> int:
    """Computes Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return compute_levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def normalize_homoglyphs(text: str) -> str:
    """Replaces common leetspeak and substitution characters with their standard alphabet equivalents."""
    normalized = text.lower()
    for sub, target in HOMOGLYPH_MAP.items():
        normalized = normalized.replace(sub, target)
    return normalized


def describe_typosquatting(domain_label: str, brand: str) -> str:
    """
    Constructs a clear, understandable explanation of the exact character substitution,
    transposition, insertion, or deletion between the domain label and the brand.
    Example:
    'Possible typosquatting: the domain uses the number 1 instead of the letter l in a name resembling Qalam.'
    """
    d_len = len(domain_label)
    b_len = len(brand)
    brand_cap = brand.capitalize()

    # 1. Exact-length character substitution check (e.g. qa1am vs qalam, paypa1 vs paypal)
    if d_len == b_len:
        diffs = []
        for i in range(d_len):
            if domain_label[i] != brand[i]:
                diffs.append((domain_label[i], brand[i]))

        if len(diffs) == 1:
            c_dom, c_br = diffs[0]
            dom_desc = f"the number {c_dom}" if c_dom.isdigit() else f"the character '{c_dom}'"
            br_desc = f"the letter {c_br}" if c_br.isalpha() else f"the character '{c_br}'"
            return f"Possible typosquatting: the domain uses {dom_desc} instead of {br_desc} in a name resembling {brand_cap}."
        elif len(diffs) > 1:
            # If all substitutions are identical (e.g. ('0', 'o') twice for g00gle)
            if len(set(diffs)) == 1:
                c_dom, c_br = diffs[0]
                dom_desc = f"the number {c_dom}" if c_dom.isdigit() else f"the character '{c_dom}'"
                br_desc = f"the letter {c_br}" if c_br.isalpha() else f"the character '{c_br}'"
                return f"Possible typosquatting: the domain uses {dom_desc} instead of {br_desc} in a name resembling {brand_cap}."
            sub_strs = [f"'{cd}' for '{cb}'" for cd, cb in diffs]
            return f"Possible typosquatting: the domain substitutes characters ({', '.join(sub_strs)}) in a name resembling {brand_cap}."

    # 2. Multi-character sequence substitutions (e.g. 'rn' for 'm', 'vv' for 'w')
    if "rn" in domain_label and "m" in brand:
        if domain_label.replace("rn", "m") == brand:
            return f"Possible typosquatting: the domain uses 'rn' instead of the letter m in a name resembling {brand_cap}."
    if "vv" in domain_label and "w" in brand:
        if domain_label.replace("vv", "w") == brand:
            return f"Possible typosquatting: the domain uses 'vv' instead of the letter w in a name resembling {brand_cap}."

    # 3. Transposition (adjacent swap, e.g. paypla vs paypal)
    if d_len == b_len:
        for i in range(d_len - 1):
            swapped = list(domain_label)
            swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
            if "".join(swapped) == brand:
                return f"Possible typosquatting: the domain transposes adjacent letters ('{domain_label[i:i+2]}') in a name resembling {brand_cap}."

    # 4. Insertion / extra character (e.g. paypaal vs paypal)
    if d_len == b_len + 1:
        for i in range(d_len):
            omitted = domain_label[:i] + domain_label[i+1:]
            if omitted == brand:
                extra = domain_label[i]
                extra_desc = f"the number {extra}" if extra.isdigit() else f"the letter '{extra}'"
                return f"Possible typosquatting: the domain inserts extra character {extra_desc} in a name resembling {brand_cap}."

    # 5. Deletion / missing character (e.g. paypl vs paypal)
    if d_len == b_len - 1:
        for i in range(b_len):
            omitted = brand[:i] + brand[i+1:]
            if domain_label == omitted:
                missing = brand[i]
                return f"Possible typosquatting: the domain omits the letter '{missing}' in a name resembling {brand_cap}."

    # 6. General fallback
    return f"Possible typosquatting: the domain closely resembles protected brand '{brand_cap}' with character variations."


def check_punycode_homographs(hostname: str) -> Dict[str, Any]:
    """
    Checks if a hostname contains punycode ('xn--') and whether decoding it
    reveals non-Latin characters masquerading as standard ASCII Latin letters.
    """
    if "xn--" not in hostname.lower():
        return {"has_punycode": False, "decoded": hostname, "is_homograph": False, "details": None}

    try:
        decoded = hostname.encode("ascii").decode("idna")
    except Exception:
        return {"has_punycode": True, "decoded": hostname, "is_homograph": True, "details": "Invalid Punycode sequence"}

    confusables_found = []
    for char in decoded:
        if char in CONFUSABLE_UNICODE:
            confusables_found.append(f"{char} (looks like '{CONFUSABLE_UNICODE[char]}')")

    is_homograph = len(confusables_found) > 0
    return {
        "has_punycode": True,
        "decoded": decoded,
        "is_homograph": is_homograph,
        "details": f"Deceptive non-Latin homoglyphs detected: {', '.join(confusables_found)}" if is_homograph else "Internationalized domain without deceptive homoglyphs"
    }


def analyze_brand_impersonation(url: str) -> Dict[str, Any]:
    """
    Comprehensive analysis detecting:
    1. Brand Impersonation in subdomains, paths, or query strings
    2. Typosquatting in the registered domain (Levenshtein distance, homoglyph mapping)
    3. Punycode deception
    """
    if not url:
        return {
            "impersonation_detected": False,
            "typosquatting_detected": False,
            "targeted_brand": None,
            "threat_type": None,
            "severity": "none",
            "risk_boost": 0,
            "reasons": []
        }

    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()

    registered_domain, subdomains, _ = extract_registered_domain_and_subdomain(hostname)
    # The primary domain name label without the TLD (e.g. 'paypal' from 'paypal.com')
    domain_label = registered_domain.split(".")[0] if registered_domain else ""

    reasons = []
    risk_boost = 0
    threat_type = None
    targeted_brand = None
    impersonation_detected = False
    typosquatting_detected = False
    edit_distance = 0

    # 1. Check Punycode Deception
    punycode_info = check_punycode_homographs(hostname)
    if punycode_info["is_homograph"]:
        reasons.append(f"Punycode homograph attack detected in domain: {punycode_info['details']}")
        risk_boost += 75
        threat_type = "punycode_homograph"

    # 2. Check each protected brand
    for brand, info in PROTECTED_BRANDS.items():
        official_domains = info.get("official_domains", set())
        official_hosts = info.get("official_hosts", set())
        institutional_domains = info.get("institutional_domains", set())

        # Exact official host match (e.g. qalam.nust.edu.pk, www.qalam.nust.edu.pk)
        is_exact_official_host = (
            hostname in official_hosts or
            any(hostname == f"www.{h}" or h == f"www.{hostname}" or hostname.endswith("." + h) for h in official_hosts)
        )

        # Official registered domain match (e.g. qalam.com, google.com)
        is_official_domain = any(
            registered_domain == off or registered_domain.endswith("." + off) for off in official_domains
        )

        # Verified institutional domain with official portal subdomain (e.g. qalam on nust.edu.pk)
        is_institutional_portal = (
            registered_domain in institutional_domains and
            (subdomains == brand or subdomains.endswith("." + brand) or f"{brand}." in subdomains)
        )

        is_official = is_exact_official_host or is_official_domain or is_institutional_portal
        if is_official:
            # Domain or verified institutional host is genuinely the brand itself!
            if registered_domain in institutional_domains or is_exact_official_host:
                display_name = "NUST Qalam" if brand == "qalam" else info.get("display_name", brand.capitalize())
            else:
                display_name = info.get("display_name", brand.capitalize())

            if is_exact_official_host or (registered_domain in institutional_domains and subdomains):
                reason_text = f"Verified official portal for {display_name}."
            else:
                reason_text = f"Verified official domain for {display_name}."

            return {
                "impersonation_detected": False,
                "typosquatting_detected": False,
                "targeted_brand": brand,
                "display_name": display_name,
                "threat_type": None,
                "severity": "safe",
                "risk_boost": 0,
                "is_official_brand_domain": True,
                "reasons": [reason_text]
            }

        # 1. Algorithmic Homoglyph Typosquatting (Character Substitution)
        normalized_label = normalize_homoglyphs(domain_label)
        if normalized_label == brand and domain_label != brand:
            typosquatting_detected = True
            targeted_brand = brand
            threat_type = "character_substitution"
            edit_distance = compute_levenshtein_distance(domain_label, brand)
            risk_boost = max(risk_boost, 50)
            explanation = describe_typosquatting(domain_label, brand)
            reasons.append(explanation)
            break

        # 2. Dynamic Levenshtein Edit Distance & Transposition/Insertion/Deletion
        edit_dist = compute_levenshtein_distance(domain_label, brand)
        norm_edit_dist = compute_levenshtein_distance(normalized_label, brand)

        # Allow edit distance 1 for brands with length >= 4, or distance 2 for brands with length >= 7
        if (edit_dist == 1 and len(brand) >= 4) or (norm_edit_dist == 1 and len(brand) >= 4) or (edit_dist == 2 and len(brand) >= 7):
            typosquatting_detected = True
            targeted_brand = brand
            threat_type = "typosquatting"
            edit_distance = min(edit_dist, norm_edit_dist)
            risk_boost = max(risk_boost, 50)
            explanation = describe_typosquatting(domain_label, brand)
            reasons.append(explanation)
            break

        # 3. Dynamic Token-Level Checks in multi-part domain labels, subdomains, and paths
        domain_label_tokens = [t for t in re.split(r"[.\-_]", domain_label) if t]
        subdomain_tokens = [t for t in re.split(r"[.\-_]", subdomains) if t]
        path_tokens = [t for t in re.split(r"[/.\-_]", path) if t]

        token_matched = False
        for tok in domain_label_tokens:
            norm_tok = normalize_homoglyphs(tok)
            if (norm_tok == brand and tok != brand) or (len(brand) >= 4 and compute_levenshtein_distance(tok, brand) <= 1):
                if domain_label != brand:
                    impersonation_detected = True
                    targeted_brand = brand
                    threat_type = "domain_brand_impersonation"
                    risk_boost = max(risk_boost, 75)
                    reasons.append(f"Brand Token Imitation: Token '{tok}' in domain '{registered_domain}' mimicks protected brand '{brand.capitalize()}'.")
                    token_matched = True
                    break
        if token_matched:
            break

        for tok in subdomain_tokens:
            norm_tok = normalize_homoglyphs(tok)
            if tok == brand or norm_tok == brand or (len(brand) >= 4 and compute_levenshtein_distance(tok, brand) <= 1):
                impersonation_detected = True
                targeted_brand = brand
                threat_type = "subdomain_brand_impersonation"
                risk_boost = max(risk_boost, 72)
                reasons.append(f"Brand Token in Subdomain: Subdomain contains brand identifier '{tok}' on unauthorized domain '{registered_domain}'.")
                token_matched = True
                break
        if token_matched:
            break

        for tok in path_tokens:
            norm_tok = normalize_homoglyphs(tok)
            if (tok == brand or norm_tok == brand) and any(kw in path for kw in ["login", "signin", "verify", "secure", "account", "update", "auth", "webscr"]):
                impersonation_detected = True
                targeted_brand = brand
                threat_type = "path_brand_impersonation"
                risk_boost = max(risk_boost, 70)
                reasons.append(f"Brand Impersonation in Path: Sensitive authentication path targets '{brand.capitalize()}' on external domain '{registered_domain}'.")
                token_matched = True
                break
        if token_matched:
            break

    severity = "none"
    if risk_boost >= 35:
        severity = "high"
    elif risk_boost > 0:
        severity = "medium"

    return {
        "impersonation_detected": impersonation_detected,
        "typosquatting_detected": typosquatting_detected,
        "targeted_brand": targeted_brand,
        "threat_type": threat_type,
        "edit_distance": edit_distance,
        "severity": severity,
        "risk_boost": risk_boost,
        "is_official_brand_domain": False,
        "reasons": reasons
    }


def analyze_userinfo_deception(url: str, parsed=None) -> Dict[str, Any]:
    """
    Extracts and evaluates RFC 3986 userinfo (@ disguise) in URL authority.
    Detects misleading trusted-looking text before '@' (domain names, brand names,
    security/authentication keywords).
    """
    if not url:
        return {"has_userinfo": False, "is_deceptive": False, "risk_boost": 0, "reasons": []}

    if not parsed:
        parsed = urlparse(url if "://" in url else "http://" + url)

    netloc = parsed.netloc or ""
    if "@" not in netloc and not parsed.username:
        return {"has_userinfo": False, "is_deceptive": False, "risk_boost": 0, "reasons": []}

    # Extract raw userinfo before @
    if "@" in netloc:
        userinfo_raw = netloc.rsplit("@", 1)[0]
    else:
        userinfo_raw = parsed.username or ""

    # Strip password if present
    username = userinfo_raw.split(":")[0] if ":" in userinfo_raw else userinfo_raw
    username_clean = username.strip().lower()
    actual_hostname = (parsed.hostname or "").lower()

    # 1. Does userinfo mimic a domain structure? (contains dots / TLD suffixes)
    tld_pattern = r"\.(com|org|net|edu|gov|co|io|test|example|info|biz|live|online|xyz|app|dev|me|us|uk|ca|de|jp|cn|in|au)(\b|/|$)"
    looks_like_domain = bool(re.search(tld_pattern, username_clean) or "." in username_clean)

    # 2. Does userinfo contain protected or recognized brand names?
    matched_brands = [b for b in PROTECTED_BRANDS if b in username_clean]
    if not matched_brands:
        common_brands = ["google", "paypal", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram", "chase", "bank"]
        matched_brands = [b for b in common_brands if b in username_clean]

    # 3. Does userinfo contain authentication/security/credential keywords?
    security_kws = ["login", "signin", "verify", "verification", "secure", "security", "account", "banking", "auth", "update", "portal", "admin", "support", "confirm", "identity", "wallet", "webscr"]
    matched_kws = [kw for kw in security_kws if kw in username_clean]

    is_deceptive = bool(looks_like_domain or matched_brands or matched_kws)

    reasons = []
    if is_deceptive:
        details = []
        if looks_like_domain:
            details.append(f"domain-like structure ('{username}')")
        if matched_brands:
            details.append(f"brand identifier ('{', '.join(b.capitalize() for b in matched_brands)}')")
        if matched_kws:
            details.append(f"security keyword ('{', '.join(matched_kws)}')")
        
        reasons.append(
            f"Deceptive URL Userinfo: The URL uses an '@' character to disguise the destination host ('{actual_hostname}') behind deceptive prefix credentials ('{username}', displaying {', '.join(details)}). Browsers ignore everything before '@' and connect directly to '{actual_hostname}'."
        )
    else:
        reasons.append(
            f"Suspicious URL Userinfo: The URL authority contains '@' credentials ('{username}@{actual_hostname}'), an irregular syntax frequently exploited in phishing attacks."
        )

    return {
        "has_userinfo": True,
        "userinfo": username,
        "actual_hostname": actual_hostname,
        "looks_like_domain": looks_like_domain,
        "matched_brands": matched_brands,
        "matched_keywords": matched_kws,
        "is_deceptive": is_deceptive,
        "risk_boost": 80 if is_deceptive else 45,
        "reasons": reasons
    }

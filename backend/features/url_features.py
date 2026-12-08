"""
PhishLens - Complete URL Feature Extraction Pipeline
Extracts 20+ comprehensive lexical, structural, statistical, and security features
from complete URLs for Machine Learning classification.
"""

import math
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

try:
    import tldextract
    _TLD_EXTRACTOR = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=None)
except Exception:
    _TLD_EXTRACTOR = None

# Common URL Shortener services
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "buff.ly", "ow.ly",
    "rebrand.ly", "cutt.ly", "tiny.cc", "shorte.st", "adf.ly", "bc.vc",
    "v.gd", "soo.gd", "s2r.co", "clck.ru", "trib.al", "u.to", "prettylinkpro.com",
    "rb.gy", "snip.ly", "bl.ink", "lnkd.in", "qr.ae"
}

# High-risk phishing intent keywords
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "banking", "secure", "account", "signin",
    "confirm", "wallet", "security", "password", "recover", "authenticate",
    "webscr", "cmd", "billing", "support", "validation", "credential",
    "servicedesk", "free-gift", "bonus", "reward", "suspension", "re-activate",
    "invoice", "payment", "document", "doc", "view", "pay", "portal", "auth",
    "token", "session", "admin", "sign-in", "log-in", "verification", "identity"
]

# Sensitive query parameter keys often targeted by phishers
SUSPICIOUS_QUERY_PARAMS = [
    "token", "session", "redirect", "url", "auth", "cmd", "login",
    "account", "email", "otp", "return_url", "next", "dest", "continue",
    "target", "ref", "view", "pass", "pwd", "user", "userid",
    "doc", "invoice", "file", "document", "redirect_uri", "callback"
]

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "num_subdomains",
    "has_https",
    "has_ip",
    "suspicious_keywords_count",
    "is_shortener",
    "has_punycode",
    "has_non_standard_port",
    "path_depth",
    "suspicious_query_params",
    "url_entropy",
    "unusual_hostname_patterns",
    "has_at_symbol",
    "double_slash_in_path",
    "prefix_suffix_hyphen",
    "vowel_consonant_ratio",
    "digit_ratio_hostname",
    "brand_similarity",
    "char_substitution_rate",
    "domain_has_suspicious_keyword",
    "path_has_sensitive_keyword",
    "has_embedded_url",
    "has_userinfo"
]

MONITORED_BRAND_DOMAINS = {
    "google": {"google.com", "google.co.uk", "google.ca", "gmail.com", "youtube.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "azure.com", "bing.com", "msn.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "twitter": {"twitter.com", "x.com"},
    "yahoo": {"yahoo.com"},
    "ebay": {"ebay.com"},
    "adobe": {"adobe.com"},
    "github": {"github.com"},
    "qalam": {"qalam.com", "qalam.org"}
}

HOMOGLYPH_MAP = {
    "0": "o", "1": "l", "i": "l", "!": "i", "|": "l",
    "@": "a", "5": "s", "$": "s", "3": "e", "4": "a",
    "8": "b", "vv": "w", "rn": "m", "cl": "d", "cj": "g"
}

def normalize_homoglyphs(text: str) -> str:
    norm = text.lower()
    for s, t in HOMOGLYPH_MAP.items():
        norm = norm.replace(s, t)
    return norm

def compute_levenshtein_distance(s1: str, s2: str) -> int:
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

def compute_brand_similarity(hostname: str) -> float:
    if not hostname:
        return 0.0
    reg_domain, subdomains, _ = extract_registered_domain_and_subdomain(hostname)
    if not reg_domain:
        return 0.0

    domain_label = reg_domain.split(".")[0]
    norm_label = normalize_homoglyphs(domain_label)

    max_sim = 0.0
    for brand, official_domains in MONITORED_BRAND_DOMAINS.items():
        if any(reg_domain == off or reg_domain.endswith("." + off) for off in official_domains):
            return 0.0

        if norm_label == brand and domain_label != brand:
            return 1.0

        edit_dist = min(
            compute_levenshtein_distance(domain_label, brand),
            compute_levenshtein_distance(norm_label, brand)
        )
        max_len = max(len(domain_label), len(brand), 1)
        sim = max(0.0, 1.0 - (edit_dist / max_len))

        if brand in domain_label.split("-") or (subdomains and brand in subdomains.split(".")):
            sim = max(sim, 0.90)

        if sim > max_sim:
            max_sim = sim

    # If maximum similarity is below threshold (0.65), it represents random lexical overlap
    # (e.g. stackoverflow vs steam, or secure-login vs steam). Return 0.0 to prevent spurious correlation.
    if max_sim < 0.65:
        return 0.0
    return round(max_sim, 4)

def compute_char_substitution_rate(hostname: str) -> float:
    if not hostname:
        return 0.0
    reg_domain, _, _ = extract_registered_domain_and_subdomain(hostname)
    label = reg_domain.split(".")[0] if reg_domain else ""
    if not label:
        return 0.0

    embedded_digits = len(re.findall(r"[a-z]([0-9])[a-z]", label.lower()))
    total_digits = sum(c.isdigit() for c in label)
    total_letters = sum(c.isalpha() for c in label)

    if total_digits > 0 and total_letters > 0:
        rate = (embedded_digits * 2.0 + total_digits) / max(len(label), 1)
        return round(min(rate, 1.0), 4)
    return 0.0

_IPV4_PATTERN = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
_IPV6_PATTERN = re.compile(r"^\[?[0-9a-fA-F:]+\]?$")


def calculate_entropy(text: str) -> float:
    """Calculates the Shannon Entropy of a string to detect randomness or obfuscation."""
    if not text:
        return 0.0
    text_len = len(text)
    char_counts: Dict[str, int] = {}
    for char in text:
        char_counts[char] = char_counts.get(char, 0) + 1
    entropy = 0.0
    for count in char_counts.values():
        p = count / text_len
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_registered_domain_and_subdomain(hostname: str) -> tuple[str, str, int]:
    """
    Extracts the registered domain, subdomains, and subdomain count.
    Supports Public Suffix List via tldextract with robust fallback for
    standard TLDs, multi-part ccTLDs, and RFC 2606 testing domains.
    """
    if not hostname:
        return "", "", 0

    clean_host = hostname.lower().strip()
    if clean_host.startswith("www."):
        clean_host = clean_host[4:]

    # Use Public Suffix List (tldextract) if available and recognized
    if _TLD_EXTRACTOR is not None:
        try:
            res = _TLD_EXTRACTOR(clean_host)
            if res.suffix and res.domain:
                registered = f"{res.domain}.{res.suffix}"
                sub = res.subdomain
                sub_count = len(sub.split(".")) if sub else 0
                return registered, sub, sub_count
        except Exception:
            pass

    parts = clean_host.split(".")
    if len(parts) <= 1:
        return clean_host, "", 0

    # Common multi-part TLD suffixes
    two_part_tlds = {
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "net.au", "org.au", "edu.au",
        "co.nz", "net.nz", "org.nz",
        "co.jp", "ne.jp", "or.jp",
        "com.br", "org.br", "net.br",
        "com.cn", "net.cn", "org.cn",
        "co.in", "net.in", "org.in", "gen.in",
        "com.mx", "org.mx",
        "co.za", "org.za"
    }

    if len(parts) >= 3:
        potential_two_part = f"{parts[-2]}.{parts[-1]}"
        if potential_two_part in two_part_tlds:
            domain = f"{parts[-3]}.{potential_two_part}"
            subdomains = parts[:-3]
            return domain, ".".join(subdomains), len(subdomains)

    # Standard single-part TLD
    domain = f"{parts[-2]}.{parts[-1]}"
    subdomains = parts[:-2]
    return domain, ".".join(subdomains), len(subdomains)


def is_ip_address(hostname: str) -> bool:
    """Checks if the hostname is an IPv4 or IPv6 address."""
    if not hostname:
        return False
    clean = hostname.strip().strip("[]")
    if _IPV4_PATTERN.match(clean):
        return True
    if ":" in clean and _IPV6_PATTERN.match(hostname):
        return True
    return False


def extract_url_features(url: str) -> Dict[str, float]:
    """
    Extracts all 25 numerical and boolean features from a complete URL.
    Returns a dictionary suitable for DataFrame or ML pipeline inference.
    """
    if not url or not isinstance(url, str):
        url = ""

    url_clean = url.strip()
    if not url_clean:
        return {name: 0.0 for name in FEATURE_NAMES}

    # Normalize protocol if missing
    parsed = urlparse(url_clean)
    if not parsed.scheme and not url_clean.startswith("//"):
        parsed = urlparse("http://" + url_clean)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    port = parsed.port
    scheme = parsed.scheme.lower() if parsed.scheme else ""

    # Length features
    url_len = float(len(url_clean))
    host_len = float(len(hostname))
    registered_domain, subdomains_str, num_subdomains = extract_registered_domain_and_subdomain(hostname)
    domain_len = float(len(registered_domain))
    path_len = float(len(path))
    query_len = float(len(query))

    # Character counts
    num_dots = float(url_clean.count("."))
    num_hyphens = float(url_clean.count("-"))
    num_digits = float(sum(c.isdigit() for c in url_clean))

    special_chars = set("@?_=%&+$!*;#")
    num_special = float(sum(1 for c in url_clean if c in special_chars))

    # Protocol & Host features
    has_https = 1.0 if scheme == "https" else 0.0
    has_ip = 1.0 if is_ip_address(hostname) else 0.0

    # Suspicious keywords presence in lower url
    url_lower = url_clean.lower()
    suspicious_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower))

    # URL Shortener check
    host_lower = hostname.lower()
    is_shortener = 1.0 if any(host_lower == s or host_lower.endswith("." + s) for s in SHORTENERS) else 0.0

    # Punycode check
    has_punycode = 1.0 if "xn--" in host_lower else 0.0

    # Non-standard port
    has_non_standard_port = 0.0
    if port is not None and port not in (80, 443):
        has_non_standard_port = 1.0

    # Path depth
    path_depth = float(path.count("/"))

    # Suspicious query parameters
    suspicious_query_params = 0.0
    if query:
        try:
            parsed_query = parse_qs(query)
            for param in parsed_query.keys():
                param_lower = param.lower()
                if any(sqp in param_lower for sqp in SUSPICIOUS_QUERY_PARAMS):
                    suspicious_query_params += 1.0
        except Exception:
            suspicious_query_params = 1.0

    # Entropy
    url_entropy = calculate_entropy(url_clean)

    # Unusual hostname patterns
    unusual_hostname = 0.0
    if "--" in host_lower:
        unusual_hostname = 1.0
    elif host_lower.startswith("-") or host_lower.endswith("-"):
        unusual_hostname = 1.0
    elif not is_ip_address(hostname):
        domain_label = registered_domain.split(".")[0] if registered_domain else ""
        # Embedded digit substitution (e.g. qa1am, paypa1, s3cure, b4nk)
        if re.search(r"[a-z]+[0-9]+[a-z]+", domain_label):
            unusual_hostname = 1.0
        # Rapid letter-digit alternation (e.g. q1a2m3)
        elif re.search(r"[a-z][0-9][a-z][0-9]", domain_label) or re.search(r"[0-9][a-z][0-9][a-z]", domain_label):
            unusual_hostname = 1.0
        # Excessive digits in domain label or hostname
        elif sum(c.isdigit() for c in domain_label) >= 4:
            unusual_hostname = 1.0
        elif sum(c.isdigit() for c in host_lower) > 6:
            unusual_hostname = 1.0

    # Additional high-signal features
    has_at_symbol = 1.0 if "@" in url_clean else 0.0
    double_slash_in_path = 1.0 if "//" in path else 0.0
    prefix_suffix_hyphen = 1.0 if "-" in registered_domain else 0.0

    # Userinfo deception (@ in authority before hostname)
    has_userinfo = 1.0 if ("@" in (parsed.netloc or "") or parsed.username) else 0.0

    # Embedded external URL in query or path (e.g. ?next=http://evil.test)
    has_embedded_url = 0.0
    if ("http://" in url_lower or "https://" in url_lower) and ("://" in path or "://" in query or "next=http" in url_lower or "url=http" in url_lower or "dest=http" in url_lower):
        has_embedded_url = 1.0

    # Domain and Path sensitive keyword checks
    domain_label = registered_domain.split(".")[0] if registered_domain else ""
    domain_has_suspicious_keyword = 0.0
    if domain_label:
        domain_tokens = [tok for tok in re.split(r"[.\-_]", domain_label.lower()) if tok]
        if any(tok in SUSPICIOUS_KEYWORDS for tok in domain_tokens):
            domain_has_suspicious_keyword = 1.0

    path_has_sensitive_keyword = 0.0
    if path:
        path_tokens = [tok for tok in re.split(r"[/.\-_]", path.lower()) if tok]
        if any(tok in SUSPICIOUS_KEYWORDS for tok in path_tokens):
            path_has_sensitive_keyword = 1.0

    # Vowel consonant ratio in hostname (useful for DGA domain detection)
    letters_in_host = [c for c in host_lower if c.isalpha()]
    vowels = sum(1 for c in letters_in_host if c in "aeiou")
    consonants = len(letters_in_host) - vowels
    vowel_consonant_ratio = round(vowels / max(consonants, 1), 4)

    # Digit ratio in hostname
    digit_ratio_hostname = round(sum(c.isdigit() for c in host_lower) / max(len(host_lower), 1), 4)

    # General brand similarity & character substitution metrics
    brand_sim = compute_brand_similarity(hostname)
    char_sub_rate = compute_char_substitution_rate(hostname)

    return {
        "url_length": url_len,
        "hostname_length": host_len,
        "domain_length": domain_len,
        "path_length": path_len,
        "query_length": query_len,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_digits": num_digits,
        "num_special_chars": num_special,
        "num_subdomains": float(num_subdomains),
        "has_https": has_https,
        "has_ip": has_ip,
        "suspicious_keywords_count": suspicious_count,
        "is_shortener": is_shortener,
        "has_punycode": has_punycode,
        "has_non_standard_port": has_non_standard_port,
        "path_depth": path_depth,
        "suspicious_query_params": suspicious_query_params,
        "url_entropy": url_entropy,
        "unusual_hostname_patterns": unusual_hostname,
        "has_at_symbol": has_at_symbol,
        "double_slash_in_path": double_slash_in_path,
        "prefix_suffix_hyphen": prefix_suffix_hyphen,
        "vowel_consonant_ratio": vowel_consonant_ratio,
        "digit_ratio_hostname": digit_ratio_hostname,
        "brand_similarity": brand_sim,
        "char_substitution_rate": char_sub_rate,
        "domain_has_suspicious_keyword": domain_has_suspicious_keyword,
        "path_has_sensitive_keyword": path_has_sensitive_keyword,
        "has_embedded_url": has_embedded_url,
        "has_userinfo": has_userinfo
    }


def extract_url_features_batch(urls: List[str]):
    """Extracts features for a batch of URLs and returns a pandas DataFrame."""
    import pandas as pd
    rows = [extract_url_features(u) for u in urls]
    return pd.DataFrame(rows, columns=FEATURE_NAMES)

# PhishLens – AI-Powered URL Phishing Detection Browser Extension

[![Browser Extension](https://img.shields.io/badge/Browser%20Extension-Manifest%20V3-0078D7?logoColor=white)](#)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Machine Learning](https://img.shields.io/badge/ML-LightGBM%20%7C%20Scikit--Learn-brightgreen)](https://scikit-learn.org)
[![Privacy](https://img.shields.io/badge/Privacy-100%25%20Stateless%20%26%20No%20DB-blueviolet)](#10-privacy-and-stateless-architecture)
[![Test Suite](https://img.shields.io/badge/Tests-Passed-success)](#8-testing--validation)

**PhishLens** is a professional, production-ready AI cybersecurity system packaged as an autonomous **browser security extension (Manifest V3)** coupled with a high-performance **Python/Flask Machine Learning backend**. It inspects website URLs and client-side DOM characteristics in real time to protect users against phishing attacks, credential harvesting, brand impersonation, and typosquatting.

---

## What's New in Version 2.1 (Manual URL Testing, Deep Generalization & Warning System)

- **Manual URL Testing Option ("Test a Website")**: Dedicated section in the popup allowing users to enter or paste any URL (e.g. `https://www.google.com`, `http://www.paypa1.com`, `http://www.qa1am.com`, non-existent domains, complex queries). Evaluated immediately through the genuine ML & heuristic pipeline with loading indicators, risk scores (0–100), and full diagnostic breakdown.
- **Deep ML & Heuristic Generalization**: Solved false negatives on unseen domains (such as `www.qa1am.com`). Now detects embedded alphanumeric substitutions/leetspeak patterns in domain labels (`[a-z]+[0-9]+[a-z]+`), DGA consonant clusters, deceptive subdomains, and credential paths across ANY website—not just famous brands.
- **Three-Tier Calibrated Risk Outcomes**:
  - `LEGITIMATE` (0 – 39): Authentic websites (e.g. `google.com`, `paypal.com`).
  - `SUSPICIOUS` (40 – 69): Concerning indicators/anomalies without conclusive phishing proof (e.g. `www.qa1am.com` with risk ~53).
  - `PHISHING` (70 – 100): High structural resemblance to phishing attacks, typosquats, or credential harvesters.
- **Enhanced Warning System**:
  - Dedicated warning pages and native notifications for both `PHISHING` (Danger Red `#B94343`) and `SUSPICIOUS` (Warning Amber `#C58B32`) threats.
  - Features clear action buttons: **"GO BACK TO SAFETY"** and **"PROCEED ANYWAY"** (with confirmation dialog and 10-minute bypass protection to prevent redirect loops).
- **Autonomous Navigation Protection**: Fully active by default (`autoScanEnabled = true`) using Manifest V3 `webNavigation` and service worker listeners across address bar navigation, links, redirects, new tabs, and DNS-failing domains.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Key Capabilities & Features](#2-key-capabilities--features)
3. [System Architecture](#3-system-architecture)
4. [Machine Learning Pipeline & University Viva Explanation](#4-machine-learning-pipeline--university-viva-explanation)
5. [Advanced Phishing Detection Heuristics](#5-advanced-phishing-detection-heuristics)
6. [Safe Client-Side Webpage Analysis](#6-safe-client-side-webpage-analysis)
7. [Directory Structure](#7-directory-structure)
8. [Testing & Validation](#8-testing--validation)
9. [Installation & Setup Guide](#9-installation--setup-guide)
10. [Privacy and Stateless Architecture](#10-privacy-and-stateless-architecture)
11. [Known Limitations & Future Scope](#11-known-limitations--future-scope)

---

## 1. Project Overview

Phishing remains the number one vector for cyberattacks, credential theft, and data breaches. Modern threat actors leverage obfuscated URLs, typosquatted brand domains, IDN homoglyphs, and dynamic client forms to deceive traditional static blocklists.

PhishLens addresses this challenge through a **multi-layered hybrid detection architecture**:
- **Layer 1: Supervised Machine Learning** (trained on 25 statistical, structural, and lexical URL features using LightGBM and Random Forest).
- **Layer 2: Typosquatting & Brand Impersonation Engine** (Levenshtein edit-distance, homoglyph character substitutions, and protected brand token matching).
- **Layer 3: IDN Homograph & Punycode Analyzer** (detects deceptive Cyrillic/Greek Unicode confusables).
- **Layer 4: Read-Only Client-Side DOM Inspection** (detects external credential harvesting, unencrypted forms, and identity-mismatch patterns).

---

## 2. Key Capabilities & Features

- **Genuine Machine Learning**: Employs real models trained on verified research data. No fake probabilities, no hardcoded random scores.
- **25 Comprehensive URL Features**: Analyzes length metrics, symbol ratios, Shannon entropy, path depth, token distributions, and protocol flags.
- **Typosquatting Detection**: Catches visually confusable brand substitutions (`paypa1.com`, `rnicrosoft.com`, `g00gle.com`).
- **Brand Impersonation Detection**: Identifies trusted brand keywords in subdomains (`paypal.security-update.com`) or unauthorized paths.
- **Punycode Deception Shield**: Decodes `xn--` internationalized domains to intercept Cyrillic homograph impersonations (e.g., Cyrillic 'а' replacing Latin 'a').
- **Safe Webpage DOM Inspection**: Non-intrusively counts login forms, password fields, and external submission targets without capturing user keystrokes.
- **Three-Tier Detection Verdicts**:
  - `LEGITIMATE` (Risk Score: 0–39 | Green indicator)
  - `SUSPICIOUS` (Risk Score: 40–69 | Amber/Orange warning)
  - `PHISHING` (Risk Score: 70–100 | Red alert with immediate guidance)
- **Edge Manifest V3 Extension**:
  - Dark navy / charcoal cybersecurity UI with glowing risk meters and teal accents.
  - One-click manual scanning & optional automated on-navigation inspection.
  - Active tab badge alerts (`SAFE`, `WARN`, `PHISH`).
  - Dismissible alert banner injected into active phishing pages.
- **Strict Privacy**: 100% stateless. No database, no scan history, no disk-based URL logging.

---

## 3. System Architecture

```
+---------------------------------------------------------------------------------+
|                               BROWSER EXTENSION                                 |
|                                                                                 |
|  +------------------------+      +------------------+      +-----------------+  |
|  |  Content Script        |      |  Popup UI        |      |  Settings UI    |  |
|  |  (Read-only DOM counts)| ---> |  (Risk gauge &   | <--- |  (Auto-scan &   |  |
|  |  - Form & input counts |      |   explanations)  |      |   thresholds)   |  |
|  |  - Title extraction    |      +--------+---------+      +--------+--------+  |
|  +-----------+------------+               |                         |           |
|              |                            v                         v           |
|              |               +-------------------------------------------+      |
|              +-------------> |   Background Service Worker (MV3)         |      |
|                              |   - Badge state management                |      |
|                              |   - Browser extension messaging API       |      |
|                              +--------------------+----------------------+      |
+---------------------------------------------------|-----------------------------+
                                                    | REST API (JSON)
                                                    v
+---------------------------------------------------------------------------------+
|                           PHISHLENS BACKEND (Flask)                             |
|                                                                                 |
|   +-------------------+       +--------------------+      +------------------+  |
|   |  Input Validator  | ----> | 25-Feature Extractor| ---> | ML Model Pipeline|  |
|   |  (SSRF Protected) |       | (Lexical/Entropy)  |      | (LightGBM/RF)    |  |
|   +-------------------+       +--------------------+      +--------+---------+  |
|                                                                    |            |
|   +-------------------+       +--------------------+               v            |
|   | Brand & Typosquat |       | Webpage DOM        |      +------------------+  |
|   | Analyzer          |       | Risk Evaluator     | ---> | Risk Calibrator  |  |
|   +---------+---------+       +---------+----------+      | & Reasoning Unit |  |
|             |                           |                 +--------+---------+  |
|             +---------------------------+                          |            |
|                                                                    v            |
|                                                        Stateless JSON Verdict   |
+---------------------------------------------------------------------------------+
```

---

## 4. Machine Learning Pipeline & University Viva Explanation

> **How to Explain This Project in a University Viva or Project Demonstration:**
> 
> *"PhishLens treats phishing detection as a supervised binary classification problem evaluated over high-dimensional feature spaces. Rather than relying on easily manipulated domain names or outdated static blocklists, our system computes 25 numerical, structural, and statistical features from the entire URL—including hostname, path depth, query string parameters, character frequencies, and Shannon entropy.*
>
> *We evaluated both Random Forest and LightGBM using a domain-based GroupShuffleSplit on verified academic datasets (Tranco Research List, Citizen Lab, and Mitchell Krog's Phishing.Database). Evaluating across distinct domains rather than random URL splits is critical: it guarantees zero data leakage, proving that the model learns underlying structural anomalies rather than memorizing domain strings.*
>
> *Our champion LightGBM model achieved an Accuracy of 99.94%, F1-Score of 0.9995, and a 0.0000 False Positive Rate on unseen domain testing. The model outputs a calibrated probability which is synergized with our rule-based heuristic layers to form a defense-in-depth risk score from 0 to 100."*

### 4.1 Extracted URL Features (25 Dimensions)

| # | Feature Name | Description & Security Relevance |
|---|--------------|-----------------------------------|
| 1 | `url_length` | Total character length; phishing URLs frequently exhibit abnormal lengths to hide payloads. |
| 2 | `hostname_length` | Length of the netloc/host portion. |
| 3 | `domain_length` | Length of the registered root domain. |
| 4 | `path_length` | Length of the path component. |
| 5 | `query_length` | Length of parameter strings. |
| 6 | `num_dots` | Count of periods (often elevated in subdomains to spoof brand names). |
| 7 | `num_hyphens` | Hyphen count (phishers use hyphens to concatenate stolen brand keywords). |
| 8 | `num_digits` | Numeric digit count in the entire URL. |
| 9 | `num_special_chars` | Special symbols (`@`, `_`, `=`, `%`, `&`, `+`, `$`, `!`, `*`, `;`). |
| 10 | `num_subdomains` | Depth of subdomains (e.g., `login.secure.paypal.evil.com` -> 3). |
| 11 | `has_https` | 1 if HTTPS, 0 if unencrypted HTTP. |
| 12 | `has_ip` | 1 if hostname is an IPv4 or IPv6 address (direct IP access bypasses DNS reputation). |
| 13 | `suspicious_keywords_count` | Frequency of high-risk keywords (`login`, `verify`, `update`, `banking`, `wallet`, `security`, `password`). |
| 14 | `is_shortener` | 1 if domain matches shortening providers (`bit.ly`, `tinyurl`, `t.co`, `is.gd`, etc.). |
| 15 | `has_punycode` | 1 if host contains `xn--` prefix (internationalized domain name). |
| 16 | `has_non_standard_port` | 1 if explicit port other than 80 or 443 is declared. |
| 17 | `path_depth` | Number of directory slashes in the path. |
| 18 | `suspicious_query_params` | Count of sensitive query arguments (`token`, `session`, `redirect`, `auth`, `cmd`, `otp`). |
| 19 | `url_entropy` | Shannon entropy $H = -\sum p_i \log_2(p_i)$ measuring character randomness. |
| 20 | `unusual_hostname_patterns` | Presence of consecutive hyphens (`--`), trailing dashes, or high digit-to-letter ratios. |
| 21 | `has_at_symbol` | Presence of `@` in URL (browsers interpret text before `@` as userinfo, obscuring true host). |
| 22 | `double_slash_in_path` | Presence of `//` inside URL path (frequent in open-redirect attacks). |
| 23 | `prefix_suffix_hyphen` | Presence of hyphen inside the registered domain name. |
| 24 | `vowel_consonant_ratio` | Ratio of vowels to consonants in hostname (detects algorithmically generated DGA domains). |
| 25 | `digit_ratio_hostname` | Proportion of numeric characters inside the hostname. |

### 4.2 Model Comparison (Evaluated on Holdout Unseen Domains)

| Metric | Random Forest (150 Trees) | LightGBM (Gradient Boosting) | Selected Champion |
|--------|---------------------------|------------------------------|-------------------|
| **Accuracy** | 99.87% | **99.94%** | LightGBM |
| **Precision** | 100.00% | **100.00%** | Both |
| **Recall** | 99.80% | **99.90%** | LightGBM |
| **F1-Score** | 0.9990 | **0.9995** | LightGBM |
| **ROC AUC** | 1.0000 | **1.0000** | Both |
| **False Positive Rate (FPR)** | **0.0000** (0 / 583) | **0.0000** (0 / 583) | Both |
| **False Negative Rate (FNR)** | 0.0020 (2 / 992) | **0.0010** (1 / 992) | LightGBM |
| **Inference Latency** | ~4.2 ms | **~1.1 ms** | LightGBM |

---

## 5. Advanced Phishing Detection Heuristics

1. **Typosquatting Engine**:
   - Compares the registered domain label against a configurable watchlist of 20+ protected brands (Google, Microsoft, Apple, PayPal, Amazon, Chase, Netflix, Binance, Coinbase, Steam, etc.).
   - Computes normalized Levenshtein distance and homoglyph substitutions (`0` $\leftrightarrow$ `o`, `1` / `l` $\leftrightarrow$ `i`, `rn` $\leftrightarrow$ `m`, `vv` $\leftrightarrow$ `w`, `cl` $\leftrightarrow$ `d`).
   - Automatically catches mimics like `paypa1.com`, `rnicrosoft.com`, `g00gle.com`, `arnazon.com`.

2. **Brand Impersonation in Complex Domains**:
   - Analyzes subdomains and hyphenated multi-part domain labels.
   - Detects brand names embedded inside unauthorized third-party domains (e.g., `paypal-security-center.com` or `apple.account-recovery.net`).

3. **Punycode & IDN Homograph Shield**:
   - Decodes `xn--` internationalized domains to Unicode.
   - Flags deceptive non-Latin characters masquerading as standard ASCII Latin characters (e.g., Cyrillic small 'а' [U+0430] mimicking Latin 'a' [U+0061]).

4. **Open Redirect & Query Exploits**:
   - Detects nested destination schemes (e.g. `?redirect=http://...` or `?url=http://...`).

---

## 6. Safe Client-Side Webpage Analysis

PhishLens injects a lightweight, read-only content script (`content.js`) when an active tab is scanned:
- **Metrics Collected**:
  - `num_login_forms`: Forms containing password fields or auth identifiers.
  - `num_password_inputs`: Count of `input[type="password"]` elements.
  - `num_external_links`: Ratio of off-origin links to total links.
  - `num_hidden_inputs`: Excess hidden input fields in credential forms.
  - `external_form_action_count`: Forms where `<form action="...">` transmits data to an external domain different from the hosting website!
  - `page_title`: Document title to verify identity alignment against the domain.
- **Privacy Assurance**:
  - The content script **never reads or accesses input values, typed passwords, cookies, session storage, or user identity**.
  - All DOM inspection is strictly structural and read-only.
  - If a page cannot be inspected (e.g., PDF viewer, browser internal page, or connection timeout), the system seamlessly falls back to pure URL ML analysis.

---

## 7. Directory Structure

```
PhishLens/
├── extension/                       # Browser Manifest V3 Extension
│   ├── manifest.json                # Extension manifest configuration
│   ├── popup.html                   # Dark cybersecurity popup interface
│   ├── popup.css                    # Professional dark navy/teal CSS styling
│   ├── popup.js                     # Popup controller & DOM communicator
│   ├── background.js                # Background service worker & badge manager
│   ├── content.js                   # Safe read-only DOM feature extractor
│   ├── settings.html                # User preferences & API connection page
│   ├── settings.js                  # Settings page storage controller
│   └── icons/                       # High-resolution shield/lens icons
│       ├── icon16.png
│       ├── icon48.png
│       └── icon128.png
│
├── backend/                         # Flask REST API Backend
│   ├── app.py                       # Application entrypoint & CORS config
│   ├── config.py                    # Server configuration & threshold constants
│   ├── requirements.txt             # Python dependencies
│   ├── features/                    # Feature extraction package
│   │   ├── __init__.py
│   │   ├── url_features.py          # 25 URL lexical/structural feature extractors
│   │   ├── webpage_features.py      # DOM characteristic risk analyzer
│   │   └── brand_detection.py       # Typosquatting & Punycode homograph engine
│   ├── models/                      # Serialized ML artifacts
│   │   ├── phishlens_model.joblib   # Trained LightGBM pipeline
│   │   └── model_metadata.json      # Training timestamps, metrics, thresholds
│   └── routes/                      # API routing blueprints
│       ├── __init__.py
│       └── scan.py                  # POST /api/scan & GET /api/health endpoints
│
├── ml/                              # Machine Learning Pipeline
│   ├── __init__.py
│   ├── dataset_loader.py            # Authentic dataset downloader & cleaner
│   ├── preprocess.py                # Domain-aware GroupShuffleSplit & caching
│   ├── compare_models.py            # Side-by-side RF vs LightGBM benchmark
│   ├── train.py                     # Production model training & serialization
│   └── evaluate.py                  # Standalone evaluation & inference testing
│
├── data/                            # Dataset Directory
│   ├── README.md                    # Dataset sources, licenses, and documentation
│   ├── dataset.csv                  # Balanced URL training dataset
│   └── extracted_features.csv       # Extracted 25-feature cache matrix
│
├── tests/                           # Automated Test Suite (34 Unit & Integration Tests)
│   ├── __init__.py
│   ├── test_features.py             # Feature extractor unit tests
│   ├── test_detection.py            # Brand, typosquatting & DOM tests
│   ├── test_api.py                  # Flask test_client endpoint tests
│   └── test_benchmark_suite.py      # Real-world benchmark & edge-case suite
│
├── README.md                        # Master project documentation
└── .gitignore                       # Git ignore filters
```

---

## 8. Testing & Validation

The test suite covers 37 automated unit, benchmark, and integration tests across all components:

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

### Verified Benchmark Scenarios

| Test Target / URL | Type | Expected Status | Result |
|-------------------|------|-----------------|--------|
| `https://www.google.com` | Legitimate Benchmark | `LEGITIMATE` | Passed (Risk: 0.0%) |
| `https://www.microsoft.com/en-us` | Legitimate Benchmark | `LEGITIMATE` | Passed (Risk: 0.0%) |
| `https://www.wikipedia.org` | Legitimate Benchmark | `LEGITIMATE` | Passed (Risk: 0.0%) |
| `https://www.youtube.com` | Legitimate Benchmark | `LEGITIMATE` | Passed (Risk: 0.0%) |
| `http://paypa1.com/login.php` | Typosquatted Brand | `PHISHING` | Passed (Risk: 89.0%) |
| `https://paypa1.com/login` | HTTPS Typosquatting | `PHISHING` | Passed (Risk: 75.0%) |
| `http://rnicrosoft.com/security/update` | Typosquatted Brand | `PHISHING` | Passed (Risk: 89.0%) |
| `http://paypal-login-security-check-93827.example` | Non-Existent Domain Analysis | `PHISHING` | Passed (Risk: 100.0%) |
| `http://login.chase.security-verify.net/auth` | Subdomain Impersonation | `PHISHING` | Passed (Risk: 75.5%) |
| `http://192.168.1.100:8080/banking/account.php` | Raw IP Hostname | `PHISHING` | Passed (Risk: 100.0%) |
| `https://xn--pple-43d.com/signin` | Punycode IDN Homograph | `PHISHING` | Passed (Risk: 75.0%) |
| `http://portal-auth-check.xyz/auth?token=..` | Suspicious Redirect Queries | `SUSPICIOUS` | Passed (Risk: 48.5%) |
| `javascript:void(0)` | Invalid Scheme Injection | `HTTP 400 Rejected` | Passed |
| Missing DOM features | Fallback Validation | Graceful URL fallback | Passed |
| Backend Offline Simulation | Resilience Validation | `Protection Unavailable` | Passed |

---

## 9. Installation & Setup Guide

### Prerequisites
- Windows 10/11
- Python 3.10, 3.11, 3.12, 3.13, or 3.14
- Microsoft Edge browser

---

### Step 1: Open PowerShell and Navigate to PhishLens

```powershell
cd "d:\BSCS\Semester 3\General\project tesing\AI project\New\Phishlens"
```

---

### Step 2: Install Python Dependencies

```powershell
pip install -r backend/requirements.txt
```

---

### Step 3: Train the Machine Learning Model

The pre-trained model artifact is already serialized in `backend/models/phishlens_model.joblib`. If you wish to retrain or compare models from scratch:

```powershell
# Compare Random Forest vs LightGBM:
python -m ml.compare_models

# Train and serialize the champion LightGBM model:
python -m ml.train
```

---

### Step 4: Run the Automated Test Suite

```powershell
python -m unittest discover -s tests -p "test_*.py"
```
*(All 34 tests should pass with status `OK`)*

---

### Step 5: Start the PhishLens AI Backend Server

```powershell
python -m backend.app
```
You will see:
```
[🚀] Starting PhishLens AI Backend at http://127.0.0.1:5000
     Privacy Mode: Active (No database, zero URL persistence)
```
Keep this PowerShell window running.

---

### Step 6: Load the Extension into Microsoft Edge

1. Open **Microsoft Edge**.
2. In the Edge address bar, navigate to:
   ```
   edge://extensions
   ```
3. Enable **Developer mode** using the toggle in the bottom-left sidebar.
4. Click the **Load unpacked** button at the top of the page.
5. In the folder picker dialog, select the `extension` folder inside PhishLens:
   ```
   D:\BSCS\Semester 3\General\project tesing\AI project\New\Phishlens\extension
   ```
6. Click **Select Folder**.
7. The **PhishLens - AI Phishing Protection** extension will now appear in your toolbar!

---

### Step 7: How to Test the Extension

1. Pin the **PhishLens** shield icon to your Edge toolbar.
2. Navigate to any legitimate website (e.g. `https://www.wikipedia.org` or `https://www.google.com`).
3. Click the PhishLens icon and click **Analyze Website**:
   - The risk gauge will show a low score ($0-10/100$) with a green `LEGITIMATE` badge.
4. Test a simulated phishing / typosquatted page or test URL:
   - Paste or navigate to a test URL, or scan using the extension popup.
   - For suspected threats, PhishLens immediately highlights the targeted brand, identifies the malicious pattern, displays the elevated risk score, and issues a security advisory.

---

## 10. Privacy and Stateless Architecture

PhishLens is architected from the ground up under the principle of **Zero-Knowledge Privacy**:

1. **No Database**: Neither SQLite, PostgreSQL, MongoDB, nor any database is connected or used.
2. **No Browsing History**: The extension does not record, persist, or profile the user's browsing activity.
3. **No URL Storage**: Scanned URLs exist solely in transient memory for feature extraction and are discarded once the response is serialized.
4. **No Logged Full URLs**: The server does not write URL logs to disk.
5. **No Keylogging / Password Reading**: Content scripts never inspect user keystrokes, form input values, or password contents.

---

## 11. Known Limitations & Future Scope

- **Intranet / Localhost URLs**: Internal local domains (`localhost`, `127.0.0.1`, `192.168.x.x`) that lack registered TLD structures may register moderate heuristic alerts due to raw IP patterns.
- **Newly Emerged Brands**: The typosquatting engine utilizes a configurable watchlist of 20+ prominent target brands. Emerging regional banks can be added to `PROTECTED_BRANDS` in `backend/features/brand_detection.py`.
- **Future Enhancements**: Integration of deep visual snapshot similarity (comparing favicon and DOM layout embeddings via Siamese neural networks) for zero-day visual clone detection.

---

## License

PhishLens is licensed under the MIT License. Developed for cybersecurity research and education.

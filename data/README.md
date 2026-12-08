# PhishLens Dataset Documentation

This directory contains the training and evaluation datasets used by the PhishLens Machine Learning pipeline.

## 1. Dataset Overview

PhishLens uses genuine, reputable research-grade datasets of real-world legitimate and phishing URLs. No synthetic or invented records are used.

- **Target Classification**: Binary Classification
  - `0`: **Legitimate** (Safe, authentic websites)
  - `1`: **Phishing** (Deceptive, malicious, credential-harvesting websites)

## 2. Authentic Data Sources

1. **Phishing URLs**:
   - **Mitchell Krog's Phishing.Database**: A community-standard, globally respected repository that actively aggregates, verifies, and publishes active phishing feeds from PhishTank, OpenPhish, CERTs, and security incident response teams.
   - **OpenPhish Public Feed**: Real-time zero-day verified phishing detections.
   - *License*: Open Source (MIT / CC-BY-SA).

2. **Legitimate URLs**:
   - **Tranco Research Top Sites List**: Developed by cybersecurity researchers from TU Delft, KU Leuven, and Stony Brook University. Tranco is the gold-standard academic baseline replacing Alexa for network security research, resilient against manipulation.
   - **Citizen Lab Global Test Lists**: Maintained by the Munk School of Global Affairs & Public Policy, University of Toronto, containing verified benign global websites.
   - *License*: Open Access / Research.

## 3. Preprocessing & Quality Assurance

The dataset preparation pipeline (`ml/dataset_loader.py`) enforces strict quality filters:
- **Deduplication**: Exact URL and canonical duplicates are filtered out.
- **Malformed URL Rejection**: Invalid schemes, empty hostnames, and unparseable strings are stripped.
- **Class Balancing**: Classes are balanced equally (50% legitimate, 50% phishing) to prevent model bias.
- **Domain-Based Stratification**: Ensures that training and testing partitions share zero overlapping root domains, eliminating data leakage and guaranteeing genuine generalisation to previously unseen websites.

## 4. How to Generate / Download Dataset

To download the latest data and build the dataset:
```powershell
python -m ml.dataset_loader
```
This produces `data/dataset.csv` with columns:
- `url`: Complete URL string
- `label`: `0` for Legitimate, `1` for Phishing

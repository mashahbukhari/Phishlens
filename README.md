# PhishLens

**AI-Based Phishing Website Detection Browser Extension**

## About the Project

PhishLens is a browser extension that helps users identify potentially harmful websites. It analyzes website URLs using a LightGBM machine-learning model and additional security checks to detect phishing attempts.

The project consists of a browser extension and a local Python Flask backend.

## Features

- Automatically scans websites during navigation.
- Allows users to test a website manually.
- Uses a LightGBM model to detect suspicious URLs.
- Checks for brand impersonation and typosquatting.
- Analyzes webpage security indicators.
- Displays risk levels and warnings.
- Provides options to return to safety or proceed to a website.

## Technologies Used

- Python
- Flask
- LightGBM
- JavaScript
- HTML and CSS
- Chromium-based browser extensions (Manifest V3)

## Dataset and Sources

The dataset contains legitimate and phishing URLs collected from the following sources:

**Phishing URLs:**
- [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) — [Direct URL feed](https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt)
- [OpenPhish](https://openphish.com/) — [Direct URL feed](https://openphish.com/feed.txt)

**Legitimate URLs:**
- [Citizen Lab](https://github.com/citizenlab/test-lists) — [Global URL list](https://raw.githubusercontent.com/citizenlab/test-lists/master/lists/global.csv)
- [Tranco](https://tranco-list.eu/) — [Top 1 Million domains](https://tranco-list.eu/top-1m.csv.zip)

## Installation and Setup

### 1. Download the Project

Clone the repository:

```bash
git clone https://github.com/mashahbukhari/Phishlens.git
```

Alternatively, download the repository as a ZIP file and extract it.

### 2. Install Backend Requirements

Open a terminal in the project folder and run:

```bash
pip install -r backend/requirements.txt
```

### 3. Start the Backend

From the project root folder, run:

```bash
python -m backend.app
```

The Flask backend will start locally.

### 4. Install the Browser Extension

1. Open your browser's extensions page.
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the project's `extension` folder.
5. Make sure PhishLens is enabled.

The backend must be running for the extension to communicate with it.

## Dataset Preparation (Optional)

The project already includes `data/dataset.csv`, so downloading the dataset again is not required.

To collect and prepare the dataset again from the available sources, run this command from the project root directory:

```bash
python -m ml.dataset_loader
```

An internet connection is required to download the data.

**Note:** Running this command may replace the existing dataset.

## Model Training (Optional)

PhishLens already includes a trained LightGBM model, so you do not need to train it again to use the project.

If you want to train the model again:

1. Make sure the required Python packages are installed.
2. Make sure `data/dataset.csv` is available.
3. Run the following command from the project root directory:

```bash
python -m ml.train
```

The newly trained model and its metadata will be saved in `backend/models/`.

## Model Evaluation

The LightGBM model was evaluated on a separate test set that was not used during training.

- Accuracy: 99.89%
- Precision: 99.91%
- Recall: 99.91%
- F1-score: 99.91%

## Team Contributions

**1. Syed Muhammad Ali Shah (550925)**
- Machine-learning model development using LightGBM.
- Dataset preparation and feature extraction.
- Backend development and phishing detection logic.
- Model testing and evaluation.

**2. Qazi Muhammad Anas Alam (553047)**
- Browser extension development.
- User interface and warning system.
- Integration of the extension with the Flask backend.
- Testing and project documentation.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
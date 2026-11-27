# AI SMS Safety Analyzer

An AI-based application that checks SMS messages for **spam, scam and phishing** risk. It combines a machine learning text classifier, rule-based indicators and offline URL analysis, then explains the result and suggests what to do next.

Developed as part of the **SWYNEX Technologies Artificial Intelligence Internship**.

---

## Overview

People receive many unwanted and potentially fraudulent text messages, and it is not always easy to tell which are harmful. This project lets a user paste a message into a web interface and get:

- A **Spam / Not Spam** prediction with a confidence score
- An overall safety assessment
- The indicators and words that influenced the result
- Recommended actions and official Indian reporting channels

Message analysis runs locally. Message content is not sent to an external API.

## Features

| Feature | Description |
|---|---|
| SMS classification | TF-IDF with Logistic Regression |
| Risk level | Low, Medium or High, based on prediction, confidence and indicators |
| Suspicious indicators | Detects prize, urgency, financial, promotional and call-to-action language, and web links |
| URL analysis | Offline heuristic scanning of links using `barb-phish` |
| Risk synthesis | Combines text and URL evidence into one assessment |
| Explainability | Shows which words pushed the model toward or away from spam |
| Safety guidance | Gives actions suited to the assessment, with TRAI, DoT and Cyber Crime channels |

## How It Works

```text
SMS message
   │
   ├── ML classifier ──────► Prediction + confidence
   ├── Keyword rules ──────► Indicators + risk level
   └── URL scanner ────────► Link verdicts
                │
                ▼
         Risk synthesis
                │
                ▼
   Assessment + explanation + guidance
```

### Assessment States

| State | Meaning |
|---|---|
| **SCAM** | A phishing link, or a suspicious link together with suspicious message content |
| **SPAM** | Classified as spam with at least 85% confidence, or with 3 or more indicators |
| **UNCERTAIN** | Borderline confidence, conflicting evidence, failed URL check or unrecognised vocabulary |
| **NO THREAT DETECTED** | Classified as not spam with at least 70% confidence and no other concern |

Rules are applied in priority order, with link threats checked first.

## Technology Stack

- **Language:** Python
- **Interface:** Streamlit
- **Machine learning:** scikit-learn 1.6.1
- **URL analysis:** barb-phish 1.8.0
- **Data handling and model storage:** pandas, Joblib

## Model Details

| Item | Value |
|---|---|
| Dataset | [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) |
| Features | TF-IDF, unigrams and bigrams, up to 10,000 features, English stop words removed |
| Classifier | Logistic Regression |
| Data split | 80% training, 20% testing, stratified |
| Metrics | Accuracy, precision, recall, F1-score |
| Target | At least 90% test accuracy |

## Getting Started

### Prerequisites

- Python 3.10 or later
- Git

### Installation

```bash
git clone https://github.com/mr-gowtham2006/SWYNEX-AI-Problem-Design.git
cd SWYNEX-AI-Problem-Design
python -m venv .venv
```

Activate the environment:

```bash
# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

Install the dependencies:

```bash
pip install -r requirements_app.txt
```

### Run the Application

```bash
streamlit run app.py
```

Then open the local address shown in the terminal.

### Retrain the Model (Optional)

A trained model is included. To rebuild it, run the following in the same environment. The script downloads the dataset if it is not already present.

```bash
pip install pandas
python task-2/train_model.py
```

### Command-Line Usage

```bash
python task-2/predict.py               # Basic prediction
python task-3/intelligent_detector.py  # Detailed analysis
```

## Testing

Run any of the validation scripts from the project root:

```bash
python test_task43.py           # URL extraction and analysis
python test_task44.py           # Risk synthesis
python test_task45.py           # Explainability
python test_task46.py           # Safety guidance
python test_e2e_scenarios.py    # End-to-end scenarios
```

## Project Structure

```text
SWYNEX-AI-Problem-Design/
├── app.py                    # Streamlit application
├── requirements_app.txt      # Application dependencies
├── spam_classifier.pkl       # Trained model (root copy)
├── task-2/                   # Model training and prediction
│   ├── train_model.py
│   ├── predict.py
│   └── spam_classifier.pkl   # Model used by the application
├── task-3/                   # Intelligent analysis layer
│   ├── intelligent_detector.py
│   └── evaluation_examples.md
└── test_*.py                 # Validation scripts
```

## Development Stages

| Task | Focus |
|---|---|
| 1 | AI problem design |
| 2 | Model integration |
| 3 | Intelligent analysis and error handling |
| 4 | Final web application |

## Limitations

- Processes text messages only, up to 5,000 characters.
- Trained mainly on English data, so Hinglish and other languages may not be recognised.
- Keyword indicators use simple text matching and can produce false matches.
- Results are an aid to judgement, not a definitive finding of fraud. Always verify suspicious messages independently.

## Author

**Gowtham** ([@mr-gowtham2006](https://github.com/mr-gowtham2006))

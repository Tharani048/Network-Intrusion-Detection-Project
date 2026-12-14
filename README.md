# Network Intrusion Detection System

## Machine Learning Based Cyber Attack Detection and Classification

### Project Overview

This project uses Machine Learning to identify and classify network traffic into normal traffic and different cyberattack categories.

A leakage-aware Random Forest model is trained using network traffic features and evaluated using group-based train-test validation.

### Project Objectives

- Detect normal and malicious network traffic.
- Classify network traffic into multiple attack categories.
- Identify important network features.
- Evaluate model performance using classification metrics.
- Deploy the trained model using Streamlit.

### Attack Categories

- Bots
- Brute Force
- DDoS
- DoS
- Normal Traffic
- Port Scanning
- Web Attacks

### Technologies Used

- Python
- Pandas
- NumPy
- Scikit-learn
- Random Forest
- Streamlit
- Matplotlib
- Seaborn
- Plotly

## Dataset Information

The project uses a cleaned network intrusion detection dataset.

| Dataset Details | Records |
|---|---:|
| Full Cleaned Dataset | 299,982 |
| Training Dataset | 239,985 |
| Testing Dataset | 59,997 |

**Original Dataset Size:** 300,000 records and 53 columns.

**Final Cleaned Dataset Size:** 299,982 records and 53 columns.

### Data Preparation

- Removed 18 records with conflicting labels.
- Performed group-based train-test splitting.
- Used StratifiedGroupKFold to maintain class distribution and prevent group overlap.
- Applied feature selection using training data only.

### Dataset Download

The cleaned dataset is available through Google Drive.

[⬇️ Download Cleaned Dataset (Google Drive)](https://drive.google.com/file/d/1J8_O8IOlfKXvogzxRUkSYjx5MWEtf-8U/view?usp=sharing)

**File:** cleaned_network_intrusion_dataset.csv

**Note:** Download the dataset and upload it to the Streamlit application to test the prediction system.

## Selected Features

The model uses the following 10 selected network traffic features:

1. Average Packet Size
2. Packet Length Variance
3. Subflow Fwd Bytes
4. Init_Win_bytes_backward
5. Fwd Header Length
6. Init_Win_bytes_forward
7. Fwd Packet Length Max
8. Flow IAT Max
9. Flow Bytes/s
10. Destination Port

## Model Development

**Algorithm:** Random Forest Classifier

The model was developed using group-based train-test validation to reduce data leakage.

Feature selection was performed using Mutual Information and correlation filtering on training data only.

## Model Performance

The following metrics represent performance on the independent test dataset.

| Metric | Score |
|---|---:|
| Accuracy | 99.86% |
| Macro Precision | 98.63% |
| Macro Recall | 99.66% |
| Macro F1 | 99.13% |
| Group CV Macro F1 | 99.02% |

## Project Structure

```text
Network_Intrusion_Detection/
│
├── Notebook/
│   ├── app.py
│   └── models/
│       ├── random_forest_group_leakage_safe.pkl
│       ├── label_encoder_group_leakage_safe.pkl
│       ├── selected_features_group_leakage_safe.pkl
│       └── final_model_results.csv
│
├── screenshot/
│   ├── 01_project_overview.png.png
│   ├── 02_attack_distribution.png.png
│   ├── 03_normal_vs_attack.png.png
│   ├── 04_feature_importance.png.png
│   └── 05_confusion_matrix_report.png.png
│
├── requirements.txt
└── README.md
```

## Installation

Install the required dependencies:

```bash
pip install -r requirements.txt
```

## Run Streamlit Application

```bash
cd Notebook
streamlit run app.py
```

## Model Validation

- Mutual Information feature selection was fitted using training data only.
- Group-based splitting was used to prevent identical feature-combination groups from appearing in both training and testing datasets.
- Model performance was evaluated using Accuracy, Precision, Recall, F1-score and Confusion Matrix.

## Project Screenshots

### 1. Project Overview

![Project Overview](screenshot/01_project_overview.png.png)

### 2. Attack Distribution

![Attack Distribution](screenshot/02_attack_distribution.png.png)

### 3. Normal vs Attack

![Normal vs Attack](screenshot/03_normal_vs_attack.png.png)

### 4. Feature Importance

![Feature Importance](screenshot/04_feature_importance.png.png)

### 5. Confusion Matrix and Classification Report

![Confusion Matrix](screenshot/05_confusion_matrix_report.png.png)

## Live Streamlit Application

[🚀 Open Live Network Intrusion Detection Application](https://network-intrusion-detection-project-cxuoe5vtvfftai5hpwfvef.streamlit.app/)

## Disclaimer

This project is developed for educational and research purposes. The predictions are intended to demonstrate machine learning-based network intrusion detection.

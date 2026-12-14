
# Network Intrusion Detection System

## Machine Learning Based Cyber Attack Detection and Classification

### Project Overview
This project uses Machine Learning to identify and classify network traffic
into normal traffic and different cyberattack categories.

A leakage-aware Random Forest model is trained using network traffic features
and evaluated using group-based train-test validation.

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

### Selected Features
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

### Model Performance

| Metric | Score |
|---|---:|
| Accuracy | 99.86% |
| Macro Precision | 98.63% |
| Macro Recall | 99.66% |
| Macro F1 | 99.13% |
| Group CV Macro F1 | 99.02% |

### Project Structure

```text
Network_Intrusion_Detection/
│
├── Notebook/
│   ├── app.py
│   └── models/
│       ├── random_forest_group_leakage_safe.pkl
│       ├── label_encoder_group_leakage_safe.pkl
│       ├── selected_features_group_leakage_safe.pkl
│       ├── random_forest_group_best_params_leakage_safe.pkl
│       └── final_model_results.csv
│
├── requirements.txt
└── README.md
```

### Installation

```bash
pip install -r requirements.txt
```

### Run Streamlit Application

```bash
cd Notebook
streamlit run app.py
```

### Model Validation
The model uses Mutual Information feature selection fitted on training data only.
Group-based splitting prevents identical feature-combination groups from
appearing in both training and testing sets.

### Disclaimer
This project is developed for educational and research purposes.

## 📸 Project Screenshots

### 1. Project Overview
![Project Overview](screenshots/01_project_overview.png)

### 2. Attack Distribution
![Attack Distribution](screenshots/02_attack_distribution.png)

### 3. Normal vs Attack
![Normal vs Attack](screenshots/03_normal_vs_attack.png)

### 4. Feature Importance
![Feature Importance](screenshots/04_feature_importance.png)

### 5. Confusion Matrix and Classification Report
![Confusion Matrix](screenshots/05_confusion_matrix_report.png)

Predictions should be validated before use in real-world network security systems.

### Author
Network Intrusion Detection System Project
notepad README.md

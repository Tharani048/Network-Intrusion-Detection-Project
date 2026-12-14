
# ============================================================
# NETWORK INTRUSION DETECTION SYSTEM
# Machine Learning Based Cyber Attack Detection
# Leakage-Safe Random Forest Model
# ============================================================

import streamlit as st
import pandas as pd
import numpy as np
import joblib
import os
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    classification_report
)

# ============================================================
# 1. PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Network Intrusion Detection System",
    page_icon="🛡️",
    layout="wide"
)

# Light theme styling
st.markdown("""
<style>
.stApp {
    background-color: #FAFBFD;
    color: #202938;
}
[data-testid="stSidebar"] {
    background-color: #F0F3F8;
}
[data-testid="stMetric"] {
    background-color: white;
    border: 1px solid #E2E8F0;
    padding: 15px;
    border-radius: 10px;
}
h1, h2, h3, h4, p, label {
    color: #202938;
}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Network Intrusion Detection System")

st.subheader(
    "Machine Learning Based Cyber Attack Detection and Classification System"
)

st.markdown("---")

# ============================================================
# 2. MODEL FILE PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")

MODEL_PATH = os.path.join(
    MODEL_DIR,
    "random_forest_group_leakage_safe.pkl"
)

ENCODER_PATH = os.path.join(
    MODEL_DIR,
    "label_encoder_group_leakage_safe.pkl"
)

FEATURES_PATH = os.path.join(
    MODEL_DIR,
    "selected_features_group_leakage_safe.pkl"
)

# ============================================================
# 3. LOAD MODEL FILES
# ============================================================

@st.cache_resource
def load_model_files():

    model = joblib.load(MODEL_PATH)
    label_encoder = joblib.load(ENCODER_PATH)
    features = joblib.load(FEATURES_PATH)

    return model, label_encoder, features


try:

    model, label_encoder, features = load_model_files()

    st.success(
        "✅ Leakage-Safe Random Forest Model Loaded Successfully!"
    )

except Exception as e:

    st.error(
        "Model loading failed. Please check the models folder."
    )

    st.exception(e)
    st.stop()


# ============================================================
# 4. PROJECT OVERVIEW
# ============================================================

st.markdown("## 📌 Project Overview")

col1, col2, col3 = st.columns(3)

with col1:
    st.metric("Selected Features", len(features))

with col2:
    st.metric("Attack Classes", len(label_encoder.classes_))

with col3:
    st.metric("Algorithm", "Random Forest")

st.markdown("---")


# ============================================================
# 5. SUPPORTED ATTACK TYPES
# ============================================================

st.markdown("## 🛡️ Supported Attack Types")

attack_classes = list(label_encoder.classes_)

for attack in attack_classes:
    st.write(f"• {attack}")

st.markdown("---")


# ============================================================
# 6. SELECTED MODEL FEATURES
# ============================================================

st.markdown("## 📋 Selected Model Features")

st.write(
    f"The Leakage-Safe Random Forest model uses "
    f"{len(features)} selected network traffic features:"
)

for feature in features:
    st.write(f"• {feature}")

st.markdown("---")


# ============================================================
# 7. FEATURE PREPARATION
# ============================================================

def prepare_features(data):

    missing_features = [
        col for col in features
        if col not in data.columns
    ]

    if missing_features:
        raise ValueError(
            "Missing required features: "
            + ", ".join(missing_features)
        )

    X = data[features].copy()

    for col in features:
        X[col] = pd.to_numeric(
            X[col],
            errors="coerce"
        )

    X = X.replace(
        [np.inf, -np.inf],
        np.nan
    )

    if X.isnull().any().any():

        invalid_columns = (
            X.columns[X.isnull().any()]
            .tolist()
        )

        raise ValueError(
            "Missing or invalid numeric values found in: "
            + ", ".join(invalid_columns)
            + ". Please clean these values before prediction."
        )

    return X


# ============================================================
# 8. RISK CLASSIFICATION
# ============================================================

def classify_risk(attack):

    risk_mapping = {
        "Normal Traffic": 0,
        "Bots": 55,
        "Port Scanning": 55,
        "Brute Force": 75,
        "Web Attacks": 75,
        "DoS": 90,
        "DDoS": 95
    }

    score = risk_mapping.get(attack, 75)

    if score <= 20:
        level = "Low"

    elif score <= 60:
        level = "Medium"

    elif score <= 85:
        level = "High"

    else:
        level = "Critical"

    return score, level


# ============================================================
# 9. PREDICTION FUNCTION
# ============================================================

def predict_attacks(data):

    X = prepare_features(data)

    predictions_encoded = model.predict(X)

    predictions = label_encoder.inverse_transform(
        np.asarray(predictions_encoded).astype(int)
    )

    probabilities = model.predict_proba(X)

    confidence = probabilities.max(axis=1) * 100

    risk_results = [
        classify_risk(attack)
        for attack in predictions
    ]

    risk_scores = [
        item[0] for item in risk_results
    ]

    risk_levels = [
        item[1] for item in risk_results
    ]

    return (
        predictions,
        risk_scores,
        risk_levels,
        confidence
    )


# ============================================================
# 10. MANUAL NETWORK TRAFFIC PREDICTION
# ============================================================

st.markdown("## 🔍 Manual Network Traffic Prediction")

st.write(
    "Enter network traffic feature values to predict "
    "whether the traffic is normal or malicious."
)

with st.form("manual_prediction_form"):

    manual_values = {}

    columns = st.columns(3)

    for i, feature in enumerate(features):

        with columns[i % 3]:

            manual_values[feature] = st.number_input(
                label=feature,
                value=0.0,
                format="%.6f",
                key=f"manual_{i}"
            )

    manual_submit = st.form_submit_button(
        "🚀 Predict Network Traffic",
        use_container_width=True
    )


if manual_submit:

    try:

        manual_df = pd.DataFrame(
            [manual_values],
            columns=features
        )

        predictions, scores, levels, confidence = (
            predict_attacks(manual_df)
        )

        result = predictions[0]
        risk_score = scores[0]
        risk_level = levels[0]
        prediction_confidence = confidence[0]

        st.markdown("### 🎯 Prediction Result")

        if result == "Normal Traffic":
            st.success(
                f"✅ Predicted Result: {result}"
            )
        else:
            st.error(
                f"⚠️ Predicted Result: {result}"
            )

        st.markdown("### 🛡️ Risk Assessment")

        r1, r2, r3 = st.columns(3)

        r1.metric(
            "Risk Score",
            f"{risk_score}/100"
        )

        r2.metric(
            "Risk Level",
            risk_level
        )

        r3.metric(
            "Prediction Confidence",
            f"{prediction_confidence:.2f}%"
        )

        if risk_level == "Low":

            st.success(
                "Low Risk - Normal network traffic detected."
            )

        elif risk_level == "Medium":

            st.info(
                "Medium Risk - Suspicious network activity detected. "
                "Further monitoring is recommended."
            )

        elif risk_level == "High":

            st.warning(
                "High Risk - Potentially harmful activity detected. "
                "Investigation is recommended."
            )

        else:

            st.error(
                "Critical Risk - Severe attack category detected. "
                "Immediate investigation is recommended."
            )

        st.caption(
            "Risk score is a project-defined category-based indicator, "
            "not a calibrated probability of real-world damage. "
            "Prediction confidence is shown separately."
        )

    except Exception as e:

        st.error(f"Prediction Error: {e}")


st.markdown("---")


# ============================================================
# 11. CSV FILE UPLOAD
# ============================================================

st.markdown("## 📂 Upload Network Traffic Dataset")

st.write(
    "Upload a CSV file containing all selected model features. "
    "The file may also contain the actual 'Attack Type' column."
)

uploaded_file = st.file_uploader(
    "Choose a CSV file",
    type=["csv"],
    key="network_csv_upload"
)


if uploaded_file is not None:

    try:

        df = pd.read_csv(uploaded_file)

        st.success("✅ CSV File Uploaded Successfully!")

        st.markdown("### 📊 Uploaded Dataset Information")

        info1, info2 = st.columns(2)

        with info1:
            st.metric(
                "Total Rows",
                f"{df.shape[0]:,}"
            )

        with info2:
            st.metric(
                "Total Columns",
                df.shape[1]
            )

        st.markdown("### 👀 Dataset Preview")

        st.dataframe(
            df.head(10),
            use_container_width=True
        )

        # ====================================================
        # 12. BATCH PREDICTION
        # ====================================================

        st.markdown("---")
        st.markdown("## 🤖 Batch Attack Prediction")

        if st.button(
            "🚀 Run Prediction on Uploaded Dataset",
            use_container_width=True
        ):

            try:

                with st.spinner(
                    "Processing network traffic predictions..."
                ):

                    (
                        predictions,
                        scores,
                        levels,
                        confidence
                    ) = predict_attacks(df)

                    result_df = df.copy()

                    result_df["Predicted Attack Type"] = predictions
                    result_df["Risk Score"] = scores
                    result_df["Risk Level"] = levels
                    result_df["Prediction Confidence (%)"] = (
                        confidence.round(2)
                    )

                    st.session_state["prediction_result"] = (
                        result_df
                    )

                st.success(
                    "✅ Prediction Completed Successfully!"
                )

            except Exception as e:

                st.error(f"Prediction Error: {e}")

                st.session_state.pop(
                    "prediction_result",
                    None
                )

        # ====================================================
        # 13. DISPLAY PREDICTION RESULTS
        # ====================================================

        if "prediction_result" in st.session_state:

            result_df = st.session_state["prediction_result"]

            st.markdown("---")
            st.markdown("## 📋 Prediction Results")

            st.dataframe(
                result_df.head(20),
                use_container_width=True
            )

            # =================================================
            # 14. RISK CLASSIFICATION SUMMARY
            # =================================================

            st.markdown("---")
            st.markdown("## 🚨 Risk Classification Summary")

            risk_counts = (
                result_df["Risk Level"]
                .value_counts()
                .reindex(
                    ["Low", "Medium", "High", "Critical"],
                    fill_value=0
                )
            )

            rc1, rc2, rc3, rc4 = st.columns(4)

            rc1.metric("Low Risk", f"{risk_counts['Low']:,}")
            rc2.metric("Medium Risk", f"{risk_counts['Medium']:,}")
            rc3.metric("High Risk", f"{risk_counts['High']:,}")
            rc4.metric("Critical Risk", f"{risk_counts['Critical']:,}")

            st.markdown("### Risk Level Distribution")

            st.bar_chart(risk_counts)

            st.markdown("### Risk Score Summary")

            risk_summary = (
                result_df.groupby("Risk Level")
                .agg(
                    Records=("Risk Score", "count"),
                    Average_Risk_Score=("Risk Score", "mean")
                )
                .reindex(
                    ["Low", "Medium", "High", "Critical"]
                )
            )

            st.dataframe(
                risk_summary.round(2),
                use_container_width=True
            )

            # =================================================
            # 15. ATTACK DISTRIBUTION
            # =================================================

            st.markdown("---")
            st.markdown("## 📊 Attack Distribution")

            prediction_counts = (
                result_df["Predicted Attack Type"]
                .value_counts()
            )

            st.bar_chart(prediction_counts)

            st.markdown("### Attack Type Summary")

            summary_df = pd.DataFrame({
                "Attack Type": prediction_counts.index,
                "Count": prediction_counts.values
            })

            summary_df["Percentage"] = (
                summary_df["Count"]
                / len(result_df)
                * 100
            ).round(2)

            st.dataframe(
                summary_df,
                use_container_width=True
            )

            # =================================================
            # 16. NORMAL VS ATTACK TRAFFIC
            # =================================================

            st.markdown("---")

            st.markdown(
                "## 🛡️ Normal Traffic vs Attack Traffic"
            )

            total_records = len(result_df)

            normal_count = (
                result_df["Predicted Attack Type"]
                .eq("Normal Traffic")
                .sum()
            )

            attack_count = total_records - normal_count

            normal_percentage = (
                normal_count / total_records * 100
                if total_records > 0 else 0
            )

            attack_percentage = (
                attack_count / total_records * 100
                if total_records > 0 else 0
            )

            c1, c2, c3 = st.columns(3)

            c1.metric(
                "Total Records",
                f"{total_records:,}"
            )

            c2.metric(
                "Normal Traffic",
                f"{normal_count:,}",
                f"{normal_percentage:.2f}%"
            )

            c3.metric(
                "Attack Traffic",
                f"{attack_count:,}",
                f"{attack_percentage:.2f}%"
            )

            traffic_summary = pd.DataFrame({
                "Traffic Type": [
                    "Normal Traffic",
                    "Attack Traffic"
                ],
                "Count": [
                    normal_count,
                    attack_count
                ]
            })

            st.bar_chart(
                traffic_summary.set_index("Traffic Type")
            )

            # =================================================
            # 17. FEATURE IMPORTANCE
            # =================================================

            st.markdown("---")

            st.markdown(
                "## 🌟 Random Forest Feature Importance"
            )

            importance_df = pd.DataFrame({
                "Feature": features,
                "Importance": model.feature_importances_
            })

            importance_df = importance_df.sort_values(
                by="Importance",
                ascending=False
            ).reset_index(drop=True)

            importance_df["Importance (%)"] = (
                importance_df["Importance"] * 100
            ).round(2)

            st.markdown("### Feature Importance Table")

            st.dataframe(
                importance_df,
                use_container_width=True
            )

            st.markdown("### Feature Importance Graph")

            fig, ax = plt.subplots(figsize=(10, 6))

            ax.barh(
                importance_df["Feature"][::-1],
                importance_df["Importance"][::-1]
            )

            ax.set_title(
                "Leakage-Safe Random Forest Feature Importance"
            )

            ax.set_xlabel("Importance Score")
            ax.set_ylabel("Selected Features")

            ax.grid(axis="x", alpha=0.3)

            plt.tight_layout()

            st.pyplot(fig)

            plt.close(fig)

            # =================================================
            # 18. ACTUAL VS PREDICTED COMPARISON
            # =================================================

            st.markdown("---")

            st.markdown(
                "## 🎯 Actual vs Predicted Comparison"
            )

            if "Attack Type" in result_df.columns:

                actual = result_df["Attack Type"].astype(str)

                predicted = (
                    result_df["Predicted Attack Type"]
                    .astype(str)
                )

                valid_labels = set(label_encoder.classes_)

                valid_mask = actual.isin(valid_labels)

                actual_valid = actual[valid_mask]
                predicted_valid = predicted[valid_mask]

                if len(actual_valid) > 0:

                    correct = (
                        actual_valid == predicted_valid
                    ).sum()

                    incorrect = (
                        len(actual_valid) - correct
                    )

                    accuracy = accuracy_score(
                        actual_valid,
                        predicted_valid
                    ) * 100

                    m1, m2, m3 = st.columns(3)

                    m1.metric(
                        "Total Valid Records",
                        f"{len(actual_valid):,}"
                    )

                    m2.metric(
                        "Correct Predictions",
                        f"{correct:,}"
                    )

                    m3.metric(
                        "Incorrect Predictions",
                        f"{incorrect:,}"
                    )

                    st.metric(
                        "Actual vs Predicted Accuracy",
                        f"{accuracy:.2f}%"
                    )

                    st.caption(
                        "This score measures predictions on the uploaded "
                        "dataset. It is not a separate independent test score."
                    )

                    # =========================================
                    # 19. CONFUSION MATRIX
                    # =========================================

                    st.markdown("---")

                    st.markdown("### 📉 Confusion Matrix")

                    class_names = list(label_encoder.classes_)

                    cm = confusion_matrix(
                        actual_valid,
                        predicted_valid,
                        labels=class_names
                    )

                    cm_df = pd.DataFrame(
                        cm,
                        index=class_names,
                        columns=class_names
                    )

                    st.dataframe(
                        cm_df,
                        use_container_width=True
                    )

                    # =========================================
                    # 20. CLASSIFICATION REPORT
                    # =========================================

                    st.markdown("---")

                    st.markdown(
                        "### 📑 Classification Report"
                    )

                    report = classification_report(
                        actual_valid,
                        predicted_valid,
                        labels=class_names,
                        output_dict=True,
                        zero_division=0
                    )

                    report_df = pd.DataFrame(
                        report
                    ).transpose()

                    st.dataframe(
                        report_df.round(4),
                        use_container_width=True
                    )

                else:

                    st.warning(
                        "No valid actual Attack Type labels found."
                    )

            else:

                st.info(
                    "Actual 'Attack Type' column is not available. "
                    "Only predicted results can be displayed."
                )

            # =================================================
            # 21. DOWNLOAD PREDICTION RESULTS
            # =================================================

            st.markdown("---")

            st.markdown(
                "## 📥 Download Prediction Results"
            )

            csv_data = result_df.to_csv(
                index=False
            ).encode("utf-8")

            st.download_button(
                label="⬇️ Download Predicted CSV",
                data=csv_data,
                file_name="network_intrusion_predictions.csv",
                mime="text/csv",
                use_container_width=True
            )

    except Exception as e:

        st.error("Unable to process the uploaded CSV file.")
        st.exception(e)


# ============================================================
# 22. FOOTER
# ============================================================

st.markdown("---")

st.markdown(
    """
    <div style="text-align:center;">
        <h4>🛡️ Network Intrusion Detection System</h4>
        <p>Machine Learning Based Cyber Attack Detection</p>
        <p>Algorithm: Leakage-Safe Random Forest Classifier</p>
        <p>Developed using Python, Scikit-learn and Streamlit</p>
    </div>
    """,
    unsafe_allow_html=True
)

from collections import deque

import joblib
import numpy as np
import pandas as pd

from config import MODEL_DIR, RISK_WEIGHTS, SEQUENCE_LENGTH


def load_models():
    from tensorflow.keras.models import load_model

    return {
        "clf": joblib.load(MODEL_DIR / "xgb_classifier.joblib"),
        "scaler": joblib.load(MODEL_DIR / "scaler.joblib"),
        "encoder": joblib.load(MODEL_DIR / "label_encoder.joblib"),
        "anomaly": joblib.load(MODEL_DIR / "isolation_forest.joblib"),
        "features": joblib.load(MODEL_DIR / "features.joblib"),
        "lstm": load_model(MODEL_DIR / "lstm_forecaster.keras"),
    }


def risk_level(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def prepare_row(row, models):
    features = models["features"]
    frame = pd.DataFrame([row])
    for feature in features:
        if feature not in frame.columns:
            frame[feature] = 0
    return frame[features].astype(float).replace([np.inf, -np.inf], 0).fillna(0)


def forecast_from_history(history, models):
    if len(history) < SEQUENCE_LENGTH:
        return None
    matrix = pd.DataFrame(list(history)[-SEQUENCE_LENGTH:])
    features = models["features"]
    for feature in features:
        if feature not in matrix.columns:
            matrix[feature] = 0
    matrix = matrix[features].astype(float).replace([np.inf, -np.inf], 0).fillna(0)
    scaled = models["scaler"].transform(matrix)
    sequence = np.asarray([scaled], dtype=np.float32)
    return float(models["lstm"].predict(sequence, verbose=0)[0][0]) * 100


def _metadata(row):
    keys = [
        "Timestamp", "Source IP", "Destination IP", "Source Port",
        "Destination Port", "Protocol", "Label"
    ]
    return {key: row.get(key) for key in keys if key in row}


def predict_row(row, models, history=None):
    frame = prepare_row(row, models)
    scaled = models["scaler"].transform(frame)

    probabilities = models["clf"].predict_proba(scaled)[0]
    classes = [str(c) for c in models["encoder"].classes_]
    class_probabilities = {name: float(prob) * 100 for name, prob in zip(classes, probabilities)}

    class_index = int(np.argmax(probabilities))
    attack_type = classes[class_index]
    class_confidence = float(probabilities[class_index]) * 100
    benign_probability = class_probabilities.get("BENIGN", class_probabilities.get("Benign", 0.0))
    malicious_probability = max(0.0, 100.0 - benign_probability)

    anomaly_pred = int(models["anomaly"].predict(scaled)[0])
    anomaly = anomaly_pred == -1
    anomaly_margin = float(models["anomaly"].decision_function(scaled)[0])

    forecast_probability = forecast_from_history(history, models) if history is not None else None
    forecast_for_risk = forecast_probability if forecast_probability is not None else 0.0

    forecast_contribution = RISK_WEIGHTS["forecast"] * forecast_for_risk
    classification_contribution = RISK_WEIGHTS["classification"] * malicious_probability
    anomaly_contribution = RISK_WEIGHTS["anomaly"] if anomaly else 0.0
    score = min(100.0, forecast_contribution + classification_contribution + anomaly_contribution)

    explanation = [
        f"Temporal forecast contributes {forecast_contribution:.1f} risk points.",
        f"Classifier malicious probability contributes {classification_contribution:.1f} risk points.",
    ]
    if anomaly:
        explanation.append(f"Isolation Forest anomaly adds {anomaly_contribution:.1f} risk points.")
    else:
        explanation.append("Isolation Forest did not add an anomaly penalty.")

    result = {
        "attack_type": attack_type,
        "classification_confidence": round(class_confidence, 2),
        "malicious_probability": round(malicious_probability, 2),
        "class_probabilities": {k: round(v, 2) for k, v in class_probabilities.items()},
        "forecast_probability": round(float(forecast_probability), 2) if forecast_probability is not None else None,
        "forecast_ready": forecast_probability is not None,
        "anomaly": anomaly,
        "anomaly_margin": round(anomaly_margin, 5),
        "risk_score": round(float(score), 2),
        "risk_level": risk_level(score),
        "risk_components": {
            "forecast": round(forecast_contribution, 2),
            "classification": round(classification_contribution, 2),
            "anomaly": round(anomaly_contribution, 2),
        },
        "explanation": explanation,
        "metadata": _metadata(row),
        "flow_features": {feature: round(float(frame.iloc[0][feature]), 5) for feature in models["features"]},
    }

    if history is not None:
        history.append(frame.iloc[0].to_dict())
    return result


def new_history_buffer():
    return deque(maxlen=SEQUENCE_LENGTH)


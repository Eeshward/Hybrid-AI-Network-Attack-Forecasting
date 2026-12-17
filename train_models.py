import argparse
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

from config import FEATURES, LABEL_COLUMN, MODEL_DIR, RANDOM_STATE, SEQUENCE_LENGTH


def load_data(path):
    df = pd.read_csv(path)
    available = [c for c in FEATURES if c in df.columns]
    if len(available) < 4:
        available = [c for c in df.select_dtypes(include=np.number).columns if c != LABEL_COLUMN]
    if LABEL_COLUMN not in df.columns:
        raise ValueError(f"Dataset must contain a '{LABEL_COLUMN}' column.")
    df = df.copy()
    df[available] = df[available].replace([np.inf, -np.inf], np.nan).fillna(0)
    return df, available


def train_tabular_models(df, features):
    X = df[features].astype(float)
    y_text = df[LABEL_COLUMN].astype(str)
    encoder = LabelEncoder()
    y = encoder.fit_transform(y_text)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_STATE, stratify=y
    )
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    classifier = XGBClassifier(
        n_estimators=180,
        max_depth=6,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        objective="multi:softprob",
        eval_metric="mlogloss",
        random_state=RANDOM_STATE,
        n_jobs=4,
    )
    classifier.fit(X_train_scaled, y_train)
    predictions = classifier.predict(X_test_scaled)

    accuracy = accuracy_score(y_test, predictions)
    macro_f1 = f1_score(y_test, predictions, average="macro")
    report = classification_report(
        y_test, predictions, target_names=encoder.classes_, output_dict=True, zero_division=0
    )
    matrix = confusion_matrix(y_test, predictions).tolist()

    print("XGBoost accuracy:", round(float(accuracy), 4))
    print("XGBoost macro F1:", round(float(macro_f1), 4))

    joblib.dump(classifier, MODEL_DIR / "xgb_classifier.joblib")
    joblib.dump(scaler, MODEL_DIR / "scaler.joblib")
    joblib.dump(encoder, MODEL_DIR / "label_encoder.joblib")
    joblib.dump(features, MODEL_DIR / "features.joblib")

    benign = df[df[LABEL_COLUMN].str.upper().eq("BENIGN")]
    if len(benign) < 20:
        benign = df
    anomaly_detector = IsolationForest(
        n_estimators=220, contamination=0.03, random_state=RANDOM_STATE
    )
    anomaly_detector.fit(scaler.transform(benign[features].astype(float)))
    joblib.dump(anomaly_detector, MODEL_DIR / "isolation_forest.joblib")

    importances = getattr(classifier, "feature_importances_", np.zeros(len(features)))
    feature_importance = sorted(
        [
            {"feature": feature, "importance": float(importance)}
            for feature, importance in zip(features, importances)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    metrics = {
        "xgb_accuracy": float(accuracy),
        "xgb_macro_f1": float(macro_f1),
        "classes": encoder.classes_.tolist(),
        "features": features,
        "classification_report": report,
        "confusion_matrix": matrix,
        "feature_importance": feature_importance,
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
    }
    (MODEL_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return scaler


def train_lstm_forecaster(df, features, scaler):
    import tensorflow as tf
    from tensorflow.keras import Sequential
    from tensorflow.keras.layers import Dense, Dropout, Input, LSTM

    np.random.seed(RANDOM_STATE)
    tf.random.set_seed(RANDOM_STATE)

    X = df[features].astype(float).values
    y = (~df[LABEL_COLUMN].str.upper().eq("BENIGN")).astype(int).values
    X_scaled = scaler.transform(X)

    sequences, targets = [], []
    for i in range(SEQUENCE_LENGTH, len(X_scaled)):
        sequences.append(X_scaled[i - SEQUENCE_LENGTH:i])
        targets.append(y[i])

    X_seq = np.asarray(sequences, dtype=np.float32)
    y_seq = np.asarray(targets, dtype=np.float32)
    split = int(len(X_seq) * 0.8)
    X_train, X_test = X_seq[:split], X_seq[split:]
    y_train, y_test = y_seq[:split], y_seq[split:]

    model = Sequential([
        Input(shape=(SEQUENCE_LENGTH, len(features))),
        LSTM(48),
        Dropout(0.25),
        Dense(24, activation="relu"),
        Dense(1, activation="sigmoid"),
    ])
    model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
    history = model.fit(
        X_train,
        y_train,
        validation_split=0.15,
        epochs=8,
        batch_size=64,
        verbose=1,
    )
    loss, accuracy = model.evaluate(X_test, y_test, verbose=0)
    print("LSTM test loss:", round(float(loss), 4))
    print("LSTM test accuracy:", round(float(accuracy), 4))
    model.save(MODEL_DIR / "lstm_forecaster.keras")

    metrics_path = MODEL_DIR / "metrics.json"
    metrics = json.loads(metrics_path.read_text()) if metrics_path.exists() else {}
    metrics.update({
        "lstm_test_loss": float(loss),
        "lstm_test_accuracy": float(accuracy),
        "lstm_train_accuracy": [float(v) for v in history.history.get("accuracy", [])],
        "lstm_val_accuracy": [float(v) for v in history.history.get("val_accuracy", [])],
        "lstm_train_loss": [float(v) for v in history.history.get("loss", [])],
        "lstm_val_loss": [float(v) for v in history.history.get("val_loss", [])],
        "sequence_length": SEQUENCE_LENGTH,
    })
    metrics_path.write_text(json.dumps(metrics, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--data",
        default="data/demo_network_traffic.csv",
        help="CSV containing network-flow features and a Label column.",
    )
    args = parser.parse_args()
    MODEL_DIR.mkdir(exist_ok=True)
    df, features = load_data(args.data)
    scaler = train_tabular_models(df, features)
    train_lstm_forecaster(df, features, scaler)
    print(f"Models saved to {MODEL_DIR}")


if __name__ == "__main__":
    main()

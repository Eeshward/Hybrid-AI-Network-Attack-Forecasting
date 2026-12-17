import json
from collections import Counter

import pandas as pd
from flask import Flask, jsonify, render_template, request

from adaptive_defense import recommend_response
from config import DATA_DIR, FEATURES, MODEL_DIR, RISK_THRESHOLDS, RISK_WEIGHTS, SEQUENCE_LENGTH
from predict import load_models, new_history_buffer, predict_row

app = Flask(__name__)
DATA_PATH = DATA_DIR / "demo_network_traffic.csv"
models = None
history = new_history_buffer()

required_model_files = [
    MODEL_DIR / "xgb_classifier.joblib",
    MODEL_DIR / "scaler.joblib",
    MODEL_DIR / "label_encoder.joblib",
    MODEL_DIR / "isolation_forest.joblib",
    MODEL_DIR / "features.joblib",
    MODEL_DIR / "lstm_forecaster.keras",
]

if all(path.exists() for path in required_model_files):
    try:
        models = load_models()
    except Exception as exc:
        print("Could not load models:", exc)


def load_metrics():
    metrics_path = MODEL_DIR / "metrics.json"
    if metrics_path.exists():
        try:
            return json.loads(metrics_path.read_text())
        except Exception:
            pass
    return {}


def load_dataset():
    if not DATA_PATH.exists():
        return pd.DataFrame()
    return pd.read_csv(DATA_PATH)


def dataset_stats():
    df = load_dataset()
    if df.empty:
        return {"rows": 0, "labels": {}, "protocols": {}}
    return {
        "rows": int(len(df)),
        "labels": dict(Counter(df.get("Label", pd.Series(dtype=str)).astype(str))),
        "protocols": dict(Counter(df.get("Protocol", pd.Series(dtype=str)).astype(str))),
        "mean_flow_packets_per_sec": round(float(df.get("Flow Packets/s", pd.Series([0])).mean()), 2),
        "mean_flow_bytes_per_sec": round(float(df.get("Flow Bytes/s", pd.Series([0])).mean()), 2),
    }


def demo_rows(limit=80):
    df = load_dataset()
    if df.empty:
        return []
    return df.tail(limit).to_dict(orient="records")


@app.route("/")
def index():
    return render_template("index.html",
        ready=models is not None,
        metrics=load_metrics(),
        features=(models["features"] if models is not None else FEATURES),
        risk_weights=RISK_WEIGHTS,
        risk_thresholds=RISK_THRESHOLDS,
        sequence_length=SEQUENCE_LENGTH,
    )


@app.route("/api/health")
def health():
    return jsonify({
        "model_ready": models is not None,
        "history_samples": len(history),
        "sequence_length": SEQUENCE_LENGTH,
        "dataset_available": DATA_PATH.exists(),
    })


@app.route("/api/config")
def api_config():
    return jsonify({
        "risk_weights": RISK_WEIGHTS,
        "risk_thresholds": RISK_THRESHOLDS,
        "sequence_length": SEQUENCE_LENGTH,
        "features": (models["features"] if models is not None else FEATURES),
        "metrics": load_metrics(),
    })


@app.route("/api/stats")
def api_stats():
    return jsonify({"dataset": dataset_stats(), "metrics": load_metrics()})


@app.route("/api/predict", methods=["POST"])
def api_predict():
    if models is None:
        return jsonify({"error": "Models are not trained. Run train_models.py first."}), 400
    payload = request.get_json(silent=True) or {}
    row = payload.get("features", payload)
    prediction = predict_row(row, models, history=history)
    prediction["defense"] = recommend_response(prediction)
    return jsonify(prediction)


@app.route("/api/demo")
def api_demo():
    if models is None:
        return jsonify({"error": "Models are not trained."}), 400
    try:
        limit = int(request.args.get("limit", 80))
    except ValueError:
        limit = 80
    limit = max(20, min(limit, 200))

    local_history = new_history_buffer()
    output = []
    for row in demo_rows(limit=limit):
        prediction = predict_row(row, models, history=local_history)
        prediction["defense"] = recommend_response(prediction)
        output.append(prediction)
    return jsonify(output)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

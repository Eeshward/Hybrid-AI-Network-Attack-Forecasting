from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
LOG_DIR = BASE_DIR / "logs"

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
]

LABEL_COLUMN = "Label"
RANDOM_STATE = 42
SEQUENCE_LENGTH = 10

# Risk score = forecast contribution + malicious-classification contribution + anomaly contribution.
# Forecast/classification values are percentages in the range 0..100.
RISK_WEIGHTS = {
    "forecast": 0.50,
    "classification": 0.35,
    "anomaly": 15.0,
}

RISK_THRESHOLDS = {
    "LOW": (0, 30),
    "MEDIUM": (30, 60),
    "HIGH": (60, 80),
    "CRITICAL": (80, 101),
}

DATA_DIR.mkdir(exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)

import json
import os

from sklearn.ensemble import IsolationForest
import joblib


# ------------------------------------------------------------
# Load dataset
# ------------------------------------------------------------

data_path = os.path.join(
    os.path.dirname(__file__),
    "training_data.json"
)

with open(data_path, "r") as file:
    data = json.load(file)


# ------------------------------------------------------------
# Features used by the anomaly model
# ------------------------------------------------------------

FEATURES = [
    "event_count",
    "failed_login_count",
    "port_scan_count",
    "unique_ports",
    "unique_destinations",
    "events_per_minute",
    "suspicious_activity_count",
]


# ------------------------------------------------------------
# Use only NORMAL behavior for baseline
# ------------------------------------------------------------

normal_data = [
    sample
    for sample in data
    if sample["label"] == "NORMAL"
]


X_normal = [
    [sample[feature] for feature in FEATURES]
    for sample in normal_data
]


print("Training SAOM-AI anomaly detector...")
print(
    f"Normal samples: {len(X_normal)}"
)


# ------------------------------------------------------------
# Create anomaly detector
# ------------------------------------------------------------

model = IsolationForest(
    n_estimators=200,
    contamination=0.05,
    random_state=42,
)


# ------------------------------------------------------------
# Train
# ------------------------------------------------------------

model.fit(
    X_normal
)


# ------------------------------------------------------------
# Save model
# ------------------------------------------------------------

model_path = os.path.join(
    os.path.dirname(__file__),
    "saom_anomaly_detector.joblib"
)

joblib.dump(
    {
        "model": model,
        "features": FEATURES,
    },
    model_path,
)


print("\n====================================")
print("SAOM-AI ANOMALY MODEL")
print("====================================")

print("Training completed.")

print(
    f"Model saved to: {model_path}"
)
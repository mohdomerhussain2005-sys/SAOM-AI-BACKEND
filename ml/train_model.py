import json
import os

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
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
# Features used by the model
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
# Prepare training data
# ------------------------------------------------------------

X = [
    [sample[feature] for feature in FEATURES]
    for sample in data
]

y = [
    sample["label"]
    for sample in data
]


# ------------------------------------------------------------
# Split dataset
# ------------------------------------------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)


# ------------------------------------------------------------
# Create model
# ------------------------------------------------------------

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
)


# ------------------------------------------------------------
# Train
# ------------------------------------------------------------

print("Training SAOM-AI attack classifier...")

model.fit(
    X_train,
    y_train,
)


# ------------------------------------------------------------
# Evaluate
# ------------------------------------------------------------

predictions = model.predict(X_test)

accuracy = accuracy_score(
    y_test,
    predictions,
)

print("\n====================================")
print("SAOM-AI ML MODEL RESULTS")
print("====================================")

print(
    f"Accuracy: {accuracy:.4f}\n"
)

print("Classification Report:")

print(
    classification_report(
        y_test,
        predictions,
    )
)


# ------------------------------------------------------------
# Feature importance
# ------------------------------------------------------------

print("Feature Importance:")

for feature, importance in zip(
    FEATURES,
    model.feature_importances_,
):
    print(
        f"{feature}: {importance:.4f}"
    )


# ------------------------------------------------------------
# Save model
# ------------------------------------------------------------

model_path = os.path.join(
    os.path.dirname(__file__),
    "saom_attack_classifier.joblib",
)

joblib.dump(
    {
        "model": model,
        "features": FEATURES,
    },
    model_path,
)

print("\nModel saved to:")
print(model_path)
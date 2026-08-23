import joblib


MODEL_PATH = "ml/saom_anomaly_detector.joblib"

model_data = joblib.load(MODEL_PATH)

model = model_data["model"]


FEATURES = [
    "event_count",
    "failed_login_count",
    "port_scan_count",
    "unique_ports",
    "unique_destinations",
    "events_per_minute",
]


test_cases = {
    "NORMAL": [
        2,      # event_count
        0,      # failed_login_count
        0,      # port_scan_count
        1,      # unique_ports
        1,      # unique_destinations
        0.5,    # events_per_minute
    ],

    "BRUTE_FORCE": [
        20,
        18,
        0,
        1,
        1,
        10,
    ],

    "PORT_SCAN": [
        25,
        0,
        20,
        15,
        3,
        15,
    ],

    "RANSOMWARE": [
        80,
        2,
        0,
        2,
        2,
        40,
    ],

    "UNKNOWN_BEHAVIOR": [
        150,
        0,
        40,
        50,
        30,
        90,
    ],
}


for name, values in test_cases.items():

    prediction = model.predict([values])[0]

    score = model.decision_function([values])[0]

    result = "NORMAL" if prediction == 1 else "ANOMALY"

    print("--------------------------------")
    print(f"Test: {name}")
    print(f"Result: {result}")
    print(f"Anomaly score: {score:.4f}")
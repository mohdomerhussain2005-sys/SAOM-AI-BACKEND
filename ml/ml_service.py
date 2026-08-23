from flask import Flask, request, jsonify
import joblib
import os

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

classifier_data = joblib.load(
    os.path.join(BASE_DIR, "saom_attack_classifier.joblib")
)

anomaly_data = joblib.load(
    os.path.join(BASE_DIR, "saom_anomaly_detector.joblib")
)

classifier = classifier_data["model"]
anomaly_detector = anomaly_data["model"]

FEATURES = classifier_data["features"]


@app.route("/predict", methods=["POST"])
def predict():

    try:
        data = request.get_json()

        missing = [
            feature
            for feature in FEATURES
            if feature not in data
        ]

        if missing:
            return jsonify({
                "success": False,
                "error": "Missing features",
                "missing": missing
            }), 400

        feature_vector = [
            data[feature]
            for feature in FEATURES
        ]

        # Known attack classification
        classification = classifier.predict(
            [feature_vector]
        )[0]

        probabilities = classifier.predict_proba(
            [feature_vector]
        )[0]

        confidence = max(probabilities)

        # Anomaly detection
        anomaly_prediction = anomaly_detector.predict(
            [feature_vector]
        )[0]

        anomaly_score = anomaly_detector.decision_function(
            [feature_vector]
        )[0]

        is_anomaly = bool(anomaly_prediction == -1)

        return jsonify({
            "success": True,
            "classification": classification,
            "classification_confidence": round(
                float(confidence), 4
            ),
            "anomaly": is_anomaly,
            "anomaly_score": round(
                float(anomaly_score), 4
            )
        })

    except Exception as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "success": True,
        "service": "SAOM-AI ML Service",
        "status": "running"
    })


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=8000,
        debug=False
    )
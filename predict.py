"""CLI prediction script using the saved SentinelIQ bundle."""

import joblib
import numpy as np

from ml.domain import compute_risk_level
from ml.preprocess import TEST_PATH, load_raw_dataset, split_features_and_target
from ml.train import SENTINELIQ_BUNDLE_PATH, apply_class_multipliers


def predict_sample(sample_index: int = 0) -> dict:
    """Load the saved SentinelIQ bundle and classify one raw NSL-KDD record."""
    bundle = joblib.load(SENTINELIQ_BUNDLE_PATH)
    pipeline = bundle["pipeline"]
    label_encoder = bundle["label_encoder"]
    feature_columns = bundle["feature_columns"]
    multipliers = np.asarray(bundle["class_multipliers"], dtype=float)
    iso_forest = bundle["isolation_forest"]
    anomaly_threshold = float(bundle["anomaly_threshold"])

    test_df = load_raw_dataset(TEST_PATH)
    X_test, y_test = split_features_and_target(test_df)
    sample_df = X_test.iloc[[sample_index]][feature_columns]

    probs = pipeline.predict_proba(sample_df)
    pred_idx = int(apply_class_multipliers(probs, multipliers)[0])
    predicted_class = str(label_encoder.inverse_transform([pred_idx])[0])
    confidence = float(probs[0, pred_idx])

    sample_enc = pipeline.named_steps["preprocessor"].transform(sample_df)
    anomaly_score = float(iso_forest.decision_function(sample_enc)[0])
    is_anomaly = bool(anomaly_score < anomaly_threshold)
    risk_level = compute_risk_level(predicted_class, confidence, is_anomaly=is_anomaly)

    return {
        "sample_id": sample_index,
        "prediction": predicted_class,
        "actual": str(y_test.iloc[sample_index]),
        "confidence": confidence,
        "is_anomaly": is_anomaly,
        "anomaly_score": anomaly_score,
        "risk_level": risk_level,
    }


if __name__ == "__main__":
    result = predict_sample(0)
    print("===== SENTINELIQ CLI PREDICTION =====")
    print(f"Sample ID      : {result['sample_id']}")
    print(f"Predicted class: {result['prediction']} ({result['confidence']*100:.1f}%)")
    print(f"Anomaly flag   : {'Suspicious / unknown' if result['is_anomaly'] else 'No'}")
    print(f"Risk level     : {result['risk_level']}")
    print(f"Actual class   : {result['actual']}")

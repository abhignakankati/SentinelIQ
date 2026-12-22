"""Tests for model bundle predictions, risk rules, anomaly scoring, and SHAP explanations."""

import json
import pandas as pd

from app.services.ml_service import MLService
from ml.domain import PRESET_EXAMPLES, compute_risk_level
from ml.train import SENTINELIQ_BUNDLE_PATH, SENTINELIQ_METRICS_PATH


def test_risk_level_rules():
    assert compute_risk_level("Normal", 0.99, is_anomaly=False) == "Low"
    assert compute_risk_level("Normal", 0.99, is_anomaly=True) == "Medium"
    assert compute_risk_level("Probe", 0.60) == "Medium"
    assert compute_risk_level("Probe", 0.75) == "High"
    assert compute_risk_level("DoS", 0.80) == "High"
    assert compute_risk_level("DoS", 0.95) == "Critical"
    assert compute_risk_level("R2L", 0.55) == "Critical"
    assert compute_risk_level("U2R", 0.40) == "High"


def test_metrics_json_structure_and_anti_leakage_metadata():
    assert SENTINELIQ_METRICS_PATH.exists(), "Run train_model.py first"
    metrics = json.loads(SENTINELIQ_METRICS_PATH.read_text(encoding="utf-8"))
    assert len(metrics["experiments"]) == 6
    assert metrics["selected_model_id"] in {e["id"] for e in metrics["experiments"]}
    assert "validation_macro_f1" in metrics["selection_criterion"]
    assert metrics["smote_policy"]["applied_to"] == "training_fold_only"
    assert metrics["test_counts"]["DoS"] == 7460
    assert metrics["test_counts"]["R2L"] == 2885
    assert "isolation_forest" in metrics


def test_bundle_predicts_and_explains_presets():
    assert SENTINELIQ_BUNDLE_PATH.exists(), "Run train_model.py first"
    svc = MLService()
    rows = [PRESET_EXAMPLES[k]["data"] for k in ("normal_http", "dos_syn_flood", "probe_scan")]
    df = pd.DataFrame(rows)
    results = svc.predict_dataframe(df)

    assert len(results) == 3
    valid_classes = set(svc.class_names)
    for r in results:
        assert r["predicted_class"] in valid_classes
        assert 0.0 <= r["confidence"] <= 1.0
        assert r["risk_level"] in {"Critical", "High", "Medium", "Low"}

    shap_items = svc.explain_record(results[1]["features"], results[1]["predicted_class"], top_k=5)
    assert len(shap_items) == 5
    for item in shap_items:
        assert "plain_english" in item and len(item["plain_english"]) > 10

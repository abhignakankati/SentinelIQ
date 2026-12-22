"""Inference, anomaly detection, risk scoring, and SHAP explanation service."""

from __future__ import annotations

import json
import threading
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from ml.domain import compute_risk_level, explain_direction
from ml.preprocess import TEST_PATH, load_raw_dataset, split_features_and_target
from ml.train import SENTINELIQ_BUNDLE_PATH, SENTINELIQ_METRICS_PATH, apply_class_multipliers


class ModelNotTrained(FileNotFoundError):
    """The local training bundle has not been generated yet."""


class MLService:
    """Thread-safe wrapper around the trained SentinelIQ bundle."""

    def __init__(self, bundle_path=SENTINELIQ_BUNDLE_PATH, metrics_path=SENTINELIQ_METRICS_PATH):
        self.bundle_path = bundle_path
        self.metrics_path = metrics_path
        self._lock = threading.Lock()
        self._bundle = None
        self._metrics = None
        self._explainer = None
        self._encoded_feature_names: List[str] = []
        self._sim_X: Optional[pd.DataFrame] = None
        self._sim_y: Optional[pd.Series] = None

    def _ensure_loaded(self) -> None:
        if self._bundle is not None:
            return
        with self._lock:
            if self._bundle is not None:
                return
            if not self.bundle_path.exists():
                raise ModelNotTrained(
                    f"Trained model bundle not found at {self.bundle_path}. Run `python train_model.py` first."
                )
            self._bundle = joblib.load(self.bundle_path)
            pre = self._bundle["pipeline"].named_steps["preprocessor"]
            self._encoded_feature_names = [str(n) for n in pre.get_feature_names_out()]

    @property
    def class_names(self) -> List[str]:
        self._ensure_loaded()
        return [str(c) for c in self._bundle["label_encoder"].classes_]

    @property
    def feature_columns(self) -> List[str]:
        self._ensure_loaded()
        return list(self._bundle["feature_columns"])

    def get_metrics(self) -> dict:
        if self._metrics is None and self.metrics_path.exists():
            self._metrics = json.loads(self.metrics_path.read_text(encoding="utf-8"))
        return self._metrics or {}

    def get_simulation_dataset(self):
        """Lazily load raw KDDTest+ strictly for the labeled Simulation replay mode."""
        # Load before acquiring the replay lock. Model loading uses the same lock.
        self._ensure_loaded()
        if self._sim_X is None:
            with self._lock:
                if self._sim_X is None:
                    df = load_raw_dataset(TEST_PATH)
                    X, y = split_features_and_target(df)
                    self._sim_y = y.reset_index(drop=True)
                    self._sim_X = X[self.feature_columns].reset_index(drop=True)
        return self._sim_X, self._sim_y

    def predict_dataframe(self, df: pd.DataFrame) -> List[dict]:
        """Classify a batch of raw 41-feature NSL-KDD rows with confidence, anomaly, and risk."""
        self._ensure_loaded()
        pipeline = self._bundle["pipeline"]
        label_encoder = self._bundle["label_encoder"]
        multipliers = np.asarray(self._bundle["class_multipliers"], dtype=float)
        iso_forest = self._bundle["isolation_forest"]
        anomaly_threshold = float(self._bundle["anomaly_threshold"])
        class_names = [str(c) for c in label_encoder.classes_]

        X = df[self.feature_columns].copy()
        probs = pipeline.predict_proba(X)
        pred_indices = apply_class_multipliers(probs, multipliers)

        X_enc = pipeline.named_steps["preprocessor"].transform(X)
        anomaly_scores = iso_forest.decision_function(X_enc)

        results = []
        for i in range(len(X)):
            idx = int(pred_indices[i])
            pred_class = class_names[idx]
            confidence = float(probs[i, idx])
            score = float(anomaly_scores[i])
            is_anomaly = bool(score < anomaly_threshold)
            risk_level = compute_risk_level(pred_class, confidence, is_anomaly=is_anomaly)
            prob_map = {class_names[c]: float(probs[i, c]) for c in range(len(class_names))}
            raw_features = {col: (float(X.iloc[i][col]) if isinstance(X.iloc[i][col], (int, float, np.number)) else str(X.iloc[i][col])) for col in self.feature_columns}

            results.append({
                "record_index": i,
                "predicted_class": pred_class,
                "predicted_index": idx,
                "confidence": confidence,
                "probabilities": prob_map,
                "is_anomaly": is_anomaly,
                "anomaly_score": score,
                "risk_level": risk_level,
                "features": raw_features,
            })
        return results

    def _get_tree_explainer(self):
        if self._explainer is not None:
            return self._explainer
        with self._lock:
            if self._explainer is None:
                import shap
                clf = self._bundle["pipeline"].named_steps["classifier"]
                self._explainer = shap.TreeExplainer(clf)
        return self._explainer

    def _extract_class_shap_vector(self, shap_vals, class_idx: int) -> np.ndarray:
        """Normalize SHAP output shapes across SHAP versions & estimators."""
        if isinstance(shap_vals, list):
            return np.asarray(shap_vals[class_idx][0], dtype=float)
        arr = np.asarray(shap_vals, dtype=float)
        if arr.ndim == 3:
            # shape: (n_samples, n_features, n_classes)
            return arr[0, :, class_idx]
        if arr.ndim == 2:
            return arr[0]
        return arr.reshape(-1)

    def explain_record(self, features: Dict[str, object], target_class: str, top_k: int = 5) -> List[dict]:
        """Compute top-K SHAP feature explanations in plain English for one prediction."""
        self._ensure_loaded()
        class_names = self.class_names
        if target_class not in class_names:
            return []
        class_idx = class_names.index(target_class)

        row_df = pd.DataFrame([{col: features[col] for col in self.feature_columns}])
        pre = self._bundle["pipeline"].named_steps["preprocessor"]
        clf = self._bundle["pipeline"].named_steps["classifier"]
        x_enc = pre.transform(row_df)

        try:
            if hasattr(clf, "feature_importances_"):
                explainer = self._get_tree_explainer()
                raw_shap = explainer.shap_values(x_enc)
                contrib = self._extract_class_shap_vector(raw_shap, class_idx)
            elif hasattr(clf, "coef_"):
                # Exact linear log-odds contribution relative to origin
                contrib = np.asarray(clf.coef_[class_idx], dtype=float) * np.asarray(x_enc[0], dtype=float)
            else:
                return []
        except Exception:
            # Graceful fallback: use global feature magnitude scaled by presence
            if hasattr(clf, "feature_importances_"):
                contrib = np.asarray(clf.feature_importances_, dtype=float) * np.where(x_enc[0] != 0, 1.0, 0.0)
            else:
                return []

        abs_order = np.argsort(np.abs(contrib))[::-1][:top_k]
        explanations = []
        for idx in abs_order:
            feat_name = self._encoded_feature_names[int(idx)]
            shap_val = float(contrib[int(idx)])
            feat_val = float(x_enc[0, int(idx)])
            explanations.append({
                "feature": feat_name,
                "value": feat_val,
                "shap_value": shap_val,
                "direction": "increases" if shap_val >= 0 else "decreases",
                "plain_english": explain_direction(feat_name, shap_val, feat_val),
            })
        return explanations


ml_service = MLService()

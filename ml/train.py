"""Phase 2 ML training, model comparison, threshold tuning, and anomaly detection.

Strict anti-leakage rules:
- KDDTrain+ is split 80/20 stratified into sub-train and validation sets.
- SMOTE, scaling, encoding, model fitting, model selection, per-class threshold
  tuning, and Isolation Forest calibration use ONLY sub-train / validation data.
- KDDTest+ is NEVER used for tuning or model selection. It is evaluated once per
  experiment solely to report honest final metrics in models/metrics.json.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline as ImbPipeline
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from ml.preprocess import (
    ATTACK_MAPPING_DECISIONS,
    CATEGORICAL_COLUMNS,
    FEATURE_COLUMNS,
    MODELS_DIR,
    NUMERIC_COLUMNS,
    load_train_test,
)

SENTINELIQ_BUNDLE_PATH = MODELS_DIR / "sentineliq_bundle.joblib"
SENTINELIQ_METRICS_PATH = MODELS_DIR / "metrics.json"


def build_model_preprocessor(scale_numeric: bool = False) -> ColumnTransformer:
    """Build ColumnTransformer for NSL-KDD features, optionally scaling numerics."""
    num_transformer = StandardScaler() if scale_numeric else "passthrough"
    return ColumnTransformer(
        transformers=[
            ("num", num_transformer, NUMERIC_COLUMNS),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_COLUMNS,
            ),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def compute_smote_strategy(y_subtrain: np.ndarray, floor_ratio: float = 0.15, min_floor: int = 3000) -> Dict[int, int]:
    """Compute a capped SMOTE sampling_strategy strictly from training-fold counts."""
    unique, counts = np.unique(y_subtrain, return_counts=True)
    max_count = int(counts.max())
    target_floor = max(int(max_count * floor_ratio), min_floor)
    strategy: Dict[int, int] = {}
    for cls_id, cnt in zip(unique, counts):
        if int(cnt) < target_floor:
            strategy[int(cls_id)] = target_floor
    return strategy


def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: List[str],
    normal_idx: int,
) -> dict:
    """Compute accuracy, macro/weighted metrics, binary attack FPR, and confusion matrix."""
    acc = float(accuracy_score(y_true, y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    w_prec = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    w_rec = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    w_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    # Binary False Positive Rate: Normal rows wrongly flagged as any attack
    is_actual_normal = y_true == normal_idx
    is_pred_attack = y_pred != normal_idx
    fp = int(np.sum(is_actual_normal & is_pred_attack))
    tn = int(np.sum(is_actual_normal & ~is_pred_attack))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    report = classification_report(
        y_true,
        y_pred,
        labels=list(range(len(class_names))),
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    per_class = {
        cls: {
            "precision": float(report[cls]["precision"]),
            "recall": float(report[cls]["recall"]),
            "f1": float(report[cls]["f1-score"]),
            "support": int(report[cls]["support"]),
        }
        for cls in class_names
    }
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names)))).tolist()

    return {
        "accuracy": acc,
        "macro_f1": macro_f1,
        "weighted_precision": w_prec,
        "weighted_recall": w_rec,
        "weighted_f1": w_f1,
        "false_positive_rate": fpr,
        "false_positives": fp,
        "true_negatives": tn,
        "per_class": per_class,
        "confusion_matrix": cm,
    }


def apply_class_multipliers(probs: np.ndarray, multipliers: np.ndarray) -> np.ndarray:
    """Predict class indices using per-class probability multipliers."""
    return np.argmax(probs * multipliers.reshape(1, -1), axis=1)


def tune_thresholds_on_validation(
    y_val: np.ndarray,
    val_probs: np.ndarray,
    class_names: List[str],
    normal_idx: int,
    max_fpr: float = 0.12,
) -> Tuple[np.ndarray, dict]:
    """Tune per-class probability multipliers ONLY on validation probabilities."""
    n_classes = len(class_names)
    best_mult = np.ones(n_classes, dtype=float)
    base_pred = apply_class_multipliers(val_probs, best_mult)
    best_metrics = compute_metrics(y_val, base_pred, class_names, normal_idx)
    best_score = best_metrics["macro_f1"]

    grid = [0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0]

    # Two coordinate-ascent passes over classes
    for _ in range(2):
        for c in range(n_classes):
            current_val = best_mult[c]
            for cand in grid:
                trial = best_mult.copy()
                trial[c] = cand
                pred = apply_class_multipliers(val_probs, trial)
                metrics = compute_metrics(y_val, pred, class_names, normal_idx)
                if metrics["false_positive_rate"] <= max_fpr and metrics["macro_f1"] > best_score + 1e-6:
                    best_score = metrics["macro_f1"]
                    best_mult = trial
                    best_metrics = metrics
            if best_mult[c] == current_val:
                continue

    return best_mult, {
        "tuned_on": "validation_split_from_KDDTrain+",
        "max_allowed_validation_fpr": max_fpr,
        "multipliers": {cls: float(m) for cls, m in zip(class_names, best_mult)},
        "validation_before": compute_metrics(y_val, base_pred, class_names, normal_idx),
        "validation_after": best_metrics,
    }


def extract_feature_importance(pipeline, top_n: int = 20) -> List[dict]:
    """Extract top-N feature importances from the fitted pipeline."""
    preprocessor = pipeline.named_steps["preprocessor"]
    classifier = pipeline.named_steps["classifier"]
    names = list(preprocessor.get_feature_names_out())

    if hasattr(classifier, "feature_importances_"):
        raw_imp = np.asarray(classifier.feature_importances_, dtype=float)
    elif hasattr(classifier, "coef_"):
        raw_imp = np.mean(np.abs(np.asarray(classifier.coef_, dtype=float)), axis=0)
    else:
        return []

    total = float(raw_imp.sum())
    norm_imp = raw_imp / total if total > 0 else raw_imp
    order = np.argsort(norm_imp)[::-1][:top_n]
    return [
        {"feature": str(names[i]), "importance": float(norm_imp[i])}
        for i in order
    ]


def build_experiments(smote_strategy: Dict[int, int]):
    """Return list of (id, display_name, imbalance_strategy, pipeline, uses_sample_weight)."""
    return [
        (
            "logreg_balanced",
            "Logistic Regression (class_weight=balanced)",
            "class_weight",
            ImbPipeline([
                ("preprocessor", build_model_preprocessor(scale_numeric=True)),
                ("classifier", LogisticRegression(max_iter=600, class_weight="balanced", random_state=42)),
            ]),
            False,
        ),
        (
            "logreg_smote",
            "Logistic Regression + SMOTE",
            "smote",
            ImbPipeline([
                ("preprocessor", build_model_preprocessor(scale_numeric=True)),
                ("smote", SMOTE(sampling_strategy=smote_strategy, k_neighbors=3, random_state=42)),
                ("classifier", LogisticRegression(max_iter=600, random_state=42)),
            ]),
            False,
        ),
        (
            "rf_balanced",
            "Random Forest (200 trees, class_weight=balanced)",
            "class_weight",
            ImbPipeline([
                ("preprocessor", build_model_preprocessor(scale_numeric=False)),
                ("classifier", RandomForestClassifier(
                    n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1
                )),
            ]),
            False,
        ),
        (
            "rf_smote",
            "Random Forest (200 trees) + SMOTE",
            "smote",
            ImbPipeline([
                ("preprocessor", build_model_preprocessor(scale_numeric=False)),
                ("smote", SMOTE(sampling_strategy=smote_strategy, k_neighbors=3, random_state=42)),
                ("classifier", RandomForestClassifier(
                    n_estimators=200, random_state=42, n_jobs=-1
                )),
            ]),
            False,
        ),
        (
            "xgb_weighted",
            "XGBoost (balanced sample weights)",
            "class_weight",
            ImbPipeline([
                ("preprocessor", build_model_preprocessor(scale_numeric=False)),
                ("classifier", XGBClassifier(
                    n_estimators=200,
                    max_depth=6,
                    learning_rate=0.1,
                    subsample=0.8,
                    colsample_bytree=0.8,
                    eval_metric="mlogloss",
                    random_state=42,
                    n_jobs=-1,
                )),
            ]),
            True,
        ),
        (
            "xgb_smote",
            "XGBoost + SMOTE",
            "smote",
            ImbPipeline([
                ("preprocessor", build_model_preprocessor(scale_numeric=False)),
                ("smote", SMOTE(sampling_strategy=smote_strategy, k_neighbors=3, random_state=42)),
                ("classifier", XGBClassifier(
                    n_estimators=200,
                    max_depth=6,
                    learning_rate=0.1,
                    subsample=0.8,
                    colsample_bytree=0.8,
                    eval_metric="mlogloss",
                    random_state=42,
                    n_jobs=-1,
                )),
            ]),
            False,
        ),
    ]


def run_training_pipeline() -> dict:
    """Run full Phase 2 experiment comparison and save the best deployable bundle."""
    X_train_full, y_train_full_raw, X_test, y_test_raw = load_train_test()

    label_encoder = LabelEncoder()
    y_train_full = label_encoder.fit_transform(y_train_full_raw)
    y_test = label_encoder.transform(y_test_raw)
    class_names = [str(c) for c in label_encoder.classes_]
    normal_idx = class_names.index("Normal")

    # Stratified validation split from KDDTrain+ ONLY
    X_subtrain, X_val, y_subtrain, y_val = train_test_split(
        X_train_full[FEATURE_COLUMNS],
        y_train_full,
        test_size=0.20,
        stratify=y_train_full,
        random_state=42,
    )

    smote_strategy = compute_smote_strategy(y_subtrain, floor_ratio=0.15, min_floor=3000)
    smote_named = {class_names[k]: int(v) for k, v in smote_strategy.items()}
    print(f"Split: sub-train={X_subtrain.shape}, val={X_val.shape}, KDDTest+={X_test.shape}")
    print(f"SMOTE target counts (training fold only): {smote_named}")

    sample_weights = compute_sample_weight(class_weight="balanced", y=y_subtrain)
    experiments_meta = []
    fitted_pipelines = {}
    val_probs_map = {}

    for exp_id, exp_name, imbalance, pipeline, uses_sw in build_experiments(smote_strategy):
        print(f"\n--- Training {exp_id}: {exp_name} ---")
        fit_kwargs = {"classifier__sample_weight": sample_weights} if uses_sw else {}
        pipeline.fit(X_subtrain, y_subtrain, **fit_kwargs)

        val_probs = pipeline.predict_proba(X_val)
        val_pred = np.argmax(val_probs, axis=1)
        val_metrics = compute_metrics(y_val, val_pred, class_names, normal_idx)

        # Final evaluation on KDDTest+ ONLY for honest reporting (never used for selection!)
        test_probs = pipeline.predict_proba(X_test[FEATURE_COLUMNS])
        test_pred = np.argmax(test_probs, axis=1)
        test_metrics = compute_metrics(y_test, test_pred, class_names, normal_idx)

        print(
            f"  Val Macro F1: {val_metrics['macro_f1']:.4f} | Val FPR: {val_metrics['false_positive_rate']*100:.2f}% | "
            f"Test Macro F1: {test_metrics['macro_f1']:.4f} | Test Acc: {test_metrics['accuracy']*100:.2f}%"
        )

        experiments_meta.append({
            "id": exp_id,
            "name": exp_name,
            "imbalance_strategy": imbalance,
            "validation": val_metrics,
            "test_default_threshold": test_metrics,
        })
        fitted_pipelines[exp_id] = pipeline
        val_probs_map[exp_id] = val_probs

    # Select winner strictly by VALIDATION Macro F1 (never KDDTest+!)
    best_exp = max(experiments_meta, key=lambda e: e["validation"]["macro_f1"])
    best_id = best_exp["id"]
    best_pipeline = fitted_pipelines[best_id]
    print(f"\nSelected best model by VALIDATION Macro F1: {best_id} ({best_exp['validation']['macro_f1']:.4f})")

    # Tune per-class probability multipliers strictly on validation data
    multipliers, tuning_report = tune_thresholds_on_validation(
        y_val=y_val,
        val_probs=val_probs_map[best_id],
        class_names=class_names,
        normal_idx=normal_idx,
        max_fpr=0.12,
    )

    # Check final KDDTest+ metrics once with the validation-tuned thresholds
    best_test_probs = best_pipeline.predict_proba(X_test[FEATURE_COLUMNS])
    best_test_pred_tuned = apply_class_multipliers(best_test_probs, multipliers)
    best_test_metrics_tuned = compute_metrics(y_test, best_test_pred_tuned, class_names, normal_idx)
    tuning_report["test_after"] = best_test_metrics_tuned

    # Use tuned multipliers only if they improved validation Macro F1
    val_after_f1 = tuning_report["validation_after"]["macro_f1"]
    val_before_f1 = tuning_report["validation_before"]["macro_f1"]
    use_tuned = val_after_f1 > val_before_f1
    active_multipliers = multipliers if use_tuned else np.ones(len(class_names), dtype=float)
    tuning_report["applied"] = bool(use_tuned)
    print(
        f"Threshold tuning (applied={use_tuned}): "
        f"Val F1 {val_before_f1:.4f} -> {val_after_f1:.4f} | "
        f"Test F1 {best_exp['test_default_threshold']['macro_f1']:.4f} -> {best_test_metrics_tuned['macro_f1']:.4f}"
    )

    # Train Isolation Forest strictly on NORMAL traffic from the training fold
    print("\n--- Training Isolation Forest on Normal sub-train traffic ---")
    best_preprocessor = best_pipeline.named_steps["preprocessor"]
    X_subtrain_enc = best_preprocessor.transform(X_subtrain)
    X_val_enc = best_preprocessor.transform(X_val)
    X_test_enc = best_preprocessor.transform(X_test[FEATURE_COLUMNS])

    normal_train_mask = y_subtrain == normal_idx
    iso_forest = IsolationForest(
        n_estimators=150,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    iso_forest.fit(X_subtrain_enc[normal_train_mask])

    # Calibrate threshold at 5th percentile of Normal VALIDATION scores
    val_scores = iso_forest.decision_function(X_val_enc)
    val_normal_scores = val_scores[y_val == normal_idx]
    anomaly_threshold = float(np.percentile(val_normal_scores, 5.0))

    test_scores = iso_forest.decision_function(X_test_enc)
    iso_report = {
        "trained_on": "Normal rows of KDDTrain+ sub-train split only",
        "calibration": "5th percentile of Normal validation scores (~5% normal flag rate)",
        "anomaly_threshold": anomaly_threshold,
        "validation_normal_flag_rate": float(np.mean(val_normal_scores < anomaly_threshold)),
        "validation_attack_flag_rate": float(np.mean(val_scores[y_val != normal_idx] < anomaly_threshold)),
        "test_normal_flag_rate": float(np.mean(test_scores[y_test == normal_idx] < anomaly_threshold)),
        "test_attack_flag_rate": float(np.mean(test_scores[y_test != normal_idx] < anomaly_threshold)),
    }
    print(
        f"Isolation Forest threshold={anomaly_threshold:.4f} | "
        f"Test Normal flagged={iso_report['test_normal_flag_rate']*100:.2f}% | "
        f"Test Attacks flagged={iso_report['test_attack_flag_rate']*100:.2f}%"
    )

    # Extract top feature importances from best model
    feature_importance = extract_feature_importance(best_pipeline, top_n=20)

    # Build a small representative background sample (for SHAP fallback/reference)
    rng = np.random.RandomState(42)
    bg_size = min(100, len(X_subtrain))
    bg_idx = rng.choice(len(X_subtrain), size=bg_size, replace=False)
    shap_background = X_subtrain.iloc[bg_idx].copy()

    train_counts = {str(k): int(v) for k, v in y_train_full_raw.value_counts().sort_index().items()}
    test_counts = {str(k): int(v) for k, v in y_test_raw.value_counts().sort_index().items()}

    active_test_metrics = best_test_metrics_tuned if use_tuned else best_exp["test_default_threshold"]
    active_val_metrics = tuning_report["validation_after"] if use_tuned else tuning_report["validation_before"]

    metrics_payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "selection_criterion": "validation_macro_f1 (KDDTest+ never used for selection or tuning)",
        "selected_model_id": best_id,
        "selected_model_name": best_exp["name"],
        "classes": class_names,
        "split_info": {
            "subtrain_rows": int(len(X_subtrain)),
            "validation_rows": int(len(X_val)),
            "test_rows": int(len(X_test)),
            "validation_fraction": 0.20,
            "random_state": 42,
        },
        "smote_policy": {
            "applied_to": "training_fold_only",
            "floor_ratio_of_majority": 0.15,
            "min_floor": 3000,
            "target_counts": smote_named,
        },
        "attack_mapping_decisions": ATTACK_MAPPING_DECISIONS,
        "train_counts": train_counts,
        "test_counts": test_counts,
        "selected_validation_metrics": active_val_metrics,
        "selected_test_metrics": active_test_metrics,
        "threshold_tuning": tuning_report,
        "isolation_forest": iso_report,
        "feature_importance": feature_importance,
        "experiments": experiments_meta,
        "known_limitations": [
            "NSL-KDD is a benchmark dataset from 2009 and does not reflect all modern encrypted or cloud attacks.",
            "KDDTest+ contains 17 attack subtypes absent from KDDTrain+, causing severe domain shift for R2L and U2R.",
            "U2R has only 52 total training examples in KDDTrain+, limiting recall even with class weights or SMOTE.",
            "This platform classifies uploaded or simulated connection records only; it does not capture live packets or block traffic automatically.",
        ],
    }

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "pipeline": best_pipeline,
        "label_encoder": label_encoder,
        "feature_columns": list(FEATURE_COLUMNS),
        "numeric_columns": list(NUMERIC_COLUMNS),
        "categorical_columns": list(CATEGORICAL_COLUMNS),
        "class_names": class_names,
        "class_multipliers": active_multipliers,
        "isolation_forest": iso_forest,
        "anomaly_threshold": anomaly_threshold,
        "shap_background": shap_background,
        "selected_model_id": best_id,
        "selected_model_name": best_exp["name"],
        "attack_mapping_decisions": dict(ATTACK_MAPPING_DECISIONS),
    }

    joblib.dump(bundle, SENTINELIQ_BUNDLE_PATH)
    SENTINELIQ_METRICS_PATH.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    print("\n===== PHASE 2 FINAL SUMMARY (SELECTED MODEL ON KDDTest+) =====")
    print(f"Winner (by val Macro F1): {best_exp['name']}")
    print(f"KDDTest+ Accuracy       : {active_test_metrics['accuracy']*100:.2f}%")
    print(f"KDDTest+ Macro F1       : {active_test_metrics['macro_f1']:.4f}")
    print(f"KDDTest+ Normal FPR     : {active_test_metrics['false_positive_rate']*100:.2f}%")
    for cls in class_names:
        c = active_test_metrics["per_class"][cls]
        print(f"  {cls:6s} -> P={c['precision']*100:5.1f}%  R={c['recall']*100:5.1f}%  F1={c['f1']:.3f}  n={c['support']}")
    print(f"Saved bundle : {SENTINELIQ_BUNDLE_PATH}")
    print(f"Saved metrics: {SENTINELIQ_METRICS_PATH}")
    return metrics_payload


if __name__ == "__main__":
    run_training_pipeline()

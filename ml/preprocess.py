"""Dataset loading, label mapping, and preprocessing utilities for SentinelIQ.

Upgraded from the legacy check_dataset.py script:
- Removes standalone .npy array dumps in favor of a reusable scikit-learn preprocessor.
- Fixes the duplicate "worm" key in attack_mapping (kept under "DoS" per spec).
- Keeps explicit feature column order so training and inference always match.
"""

from pathlib import Path
from typing import Tuple

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder

BASE_DIR = Path(__file__).resolve().parent.parent
TRAIN_PATH = BASE_DIR / "dataset" / "raw" / "KDDTrain+.txt"
TEST_PATH = BASE_DIR / "dataset" / "raw" / "KDDTest+.txt"
MODELS_DIR = BASE_DIR / "models"
PIPELINE_BUNDLE_PATH = MODELS_DIR / "baseline_pipeline.joblib"
METRICS_PATH = MODELS_DIR / "baseline_metrics.json"

FEATURE_COLUMNS = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

RAW_COLUMNS = FEATURE_COLUMNS + ["label", "difficulty"]

CATEGORICAL_COLUMNS = ["protocol_type", "service", "flag"]

NUMERIC_COLUMNS = [
    col for col in FEATURE_COLUMNS if col not in CATEGORICAL_COLUMNS
]

# Decision record:
# In the original check_dataset.py, "worm" appeared under BOTH DoS and R2L,
# so Python silently overwrote it to R2L. Per the SentinelIQ build spec, we keep
# "worm" under DoS and remove it from R2L.
ATTACK_MAPPING_DECISIONS = {
    "worm": "Mapped to DoS (previously duplicated under both DoS and R2L; kept DoS per spec)."
}

ATTACK_MAPPING = {
    # DoS
    "neptune": "DoS",
    "smurf": "DoS",
    "back": "DoS",
    "teardrop": "DoS",
    "pod": "DoS",
    "land": "DoS",
    "mailbomb": "DoS",
    "apache2": "DoS",
    "processtable": "DoS",
    "udpstorm": "DoS",
    "worm": "DoS",
    # Probe
    "satan": "Probe",
    "ipsweep": "Probe",
    "portsweep": "Probe",
    "nmap": "Probe",
    "mscan": "Probe",
    "saint": "Probe",
    # R2L
    "warezclient": "R2L",
    "warezmaster": "R2L",
    "guess_passwd": "R2L",
    "ftp_write": "R2L",
    "imap": "R2L",
    "phf": "R2L",
    "multihop": "R2L",
    "spy": "R2L",
    "snmpguess": "R2L",
    "snmpgetattack": "R2L",
    "httptunnel": "R2L",
    "named": "R2L",
    "sendmail": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    # U2R
    "buffer_overflow": "U2R",
    "rootkit": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "ps": "U2R",
    "xterm": "U2R",
    "sqlattack": "U2R",
}


def load_raw_dataset(path: Path = TRAIN_PATH) -> pd.DataFrame:
    """Load an NSL-KDD text file (41 features + label + difficulty)."""
    df = pd.read_csv(path, header=None, names=RAW_COLUMNS)
    return df


def map_attack_category(label: str) -> str:
    """Map a fine-grained NSL-KDD label to one of the 5 attack categories."""
    cleaned = str(label).strip().lower()
    if cleaned == "normal":
        return "Normal"
    return ATTACK_MAPPING.get(cleaned, "Unknown")


def split_features_and_target(df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series]:
    """Return ordered 41-feature DataFrame X and mapped 5-class Series y."""
    missing = [col for col in FEATURE_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Missing required feature columns: {missing}")

    X = df[FEATURE_COLUMNS].copy()
    for col in CATEGORICAL_COLUMNS:
        X[col] = X[col].astype(str).str.strip()

    y = df["label"].map(map_attack_category)
    unknown_mask = y == "Unknown"
    if unknown_mask.any():
        unknown_labels = sorted(df.loc[unknown_mask, "label"].astype(str).unique().tolist())
        raise ValueError(f"Unmapped attack labels found: {unknown_labels}")

    return X, y


def load_train_test(
    train_path: Path = TRAIN_PATH,
    test_path: Path = TEST_PATH,
) -> Tuple[pd.DataFrame, pd.Series, pd.DataFrame, pd.Series]:
    """Load and validate KDDTrain+ and KDDTest+ without fitting any transformers."""
    train_df = load_raw_dataset(train_path)
    test_df = load_raw_dataset(test_path)

    X_train, y_train = split_features_and_target(train_df)
    X_test, y_test = split_features_and_target(test_df)
    return X_train, y_train, X_test, y_test


def build_preprocessor() -> ColumnTransformer:
    """Build the unfitted ColumnTransformer for NSL-KDD features.

    Applies OneHotEncoder to categorical columns and passes numeric columns
    through unchanged, keeping a deterministic column order.
    """
    return ColumnTransformer(
        transformers=[
            ("num", "passthrough", NUMERIC_COLUMNS),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_COLUMNS,
            ),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def main() -> None:
    """Run dataset verification and print summary counts (no stale files saved)."""
    X_train, y_train, X_test, y_test = load_train_test()

    print("=== SentinelIQ Preprocessing Check ===")
    print(f"Train shape: {X_train.shape}")
    print(f"Test shape : {X_test.shape}")
    print(f"Feature count: {len(FEATURE_COLUMNS)} ({len(NUMERIC_COLUMNS)} numeric, {len(CATEGORICAL_COLUMNS)} categorical)")
    print("\nAttack mapping decisions:")
    for label, note in ATTACK_MAPPING_DECISIONS.items():
        print(f"  - {label}: {note}")

    print("\nTrain class distribution (KDDTrain+):")
    print(y_train.value_counts().sort_index().to_string())

    print("\nTest class distribution (KDDTest+):")
    print(y_test.value_counts().sort_index().to_string())

    # Double-check preprocessor fits cleanly on training data only
    preprocessor = build_preprocessor()
    X_train_enc = preprocessor.fit_transform(X_train)
    X_test_enc = preprocessor.transform(X_test)
    print(f"\nEncoded train shape: {X_train_enc.shape}")
    print(f"Encoded test shape : {X_test_enc.shape}")
    print("Unknown labels: 0")
    print("Preprocessing check passed!")


if __name__ == "__main__":
    main()

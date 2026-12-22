"""Tests for NSL-KDD preprocessing, label mapping, and column schema."""

from ml.preprocess import (
    ATTACK_MAPPING,
    ATTACK_MAPPING_DECISIONS,
    CATEGORICAL_COLUMNS,
    FEATURE_COLUMNS,
    NUMERIC_COLUMNS,
    TEST_PATH,
    build_preprocessor,
    load_raw_dataset,
    map_attack_category,
    split_features_and_target,
)


def test_worm_mapped_to_dos_and_documented():
    assert ATTACK_MAPPING["worm"] == "DoS"
    assert map_attack_category("worm") == "DoS"
    assert map_attack_category("normal") == "Normal"
    assert "worm" in ATTACK_MAPPING_DECISIONS


def test_feature_column_counts_and_disjointness():
    assert len(FEATURE_COLUMNS) == 41
    assert len(CATEGORICAL_COLUMNS) == 3
    assert len(NUMERIC_COLUMNS) == 38
    assert set(CATEGORICAL_COLUMNS).isdisjoint(NUMERIC_COLUMNS)
    assert set(CATEGORICAL_COLUMNS + NUMERIC_COLUMNS) == set(FEATURE_COLUMNS)


def test_raw_test_dataset_maps_cleanly_without_unknowns():
    test_df = load_raw_dataset(TEST_PATH)
    X_test, y_test = split_features_and_target(test_df)
    assert list(X_test.columns) == FEATURE_COLUMNS
    assert "Unknown" not in set(y_test.unique())
    assert int((test_df["label"] == "worm").sum()) == 2
    assert set(y_test.loc[test_df["label"] == "worm"]) == {"DoS"}


def test_preprocessor_handles_unseen_categorical_values():
    test_df = load_raw_dataset(TEST_PATH).head(50)
    X, _ = split_features_and_target(test_df)
    pre = build_preprocessor()
    pre.fit(X.iloc[:40])

    sample = X.iloc[[40]].copy()
    sample.loc[sample.index[0], "service"] = "brand_new_service"
    transformed = pre.transform(sample)
    assert transformed.shape[0] == 1
    assert transformed.shape[1] >= 38

"""Tests for CSV upload validation and manual single-record validation."""

import io
import pandas as pd
import pytest
from werkzeug.datastructures import FileStorage

from app.services.validation import ValidationError, validate_csv_upload, validate_manual_record
from ml.domain import PRESET_EXAMPLES
from ml.preprocess import FEATURE_COLUMNS


def _make_upload(text: str, filename: str = "sample.csv") -> FileStorage:
    return FileStorage(stream=io.BytesIO(text.encode("utf-8")), filename=filename, content_type="text/csv")


def test_valid_headered_csv_upload():
    row = PRESET_EXAMPLES["normal_http"]["data"]
    csv_text = pd.DataFrame([row])[FEATURE_COLUMNS].to_csv(index=False)
    df, name = validate_csv_upload(_make_upload(csv_text, "ok.csv"))
    assert name == "ok.csv"
    assert len(df) == 1
    assert list(df.columns) == FEATURE_COLUMNS


def test_valid_headerless_43_col_nslkdd_upload():
    row = [PRESET_EXAMPLES["dos_syn_flood"]["data"][c] for c in FEATURE_COLUMNS] + ["neptune", 21]
    line = ",".join(str(x) for x in row)
    df, _ = validate_csv_upload(_make_upload(line, "kdd.txt"))
    assert len(df) == 1
    assert df.loc[0, "service"] == "private"


def test_reject_wrong_extension():
    with pytest.raises(ValidationError, match="Only .csv or .txt"):
        validate_csv_upload(_make_upload("a,b,c", "malware.exe"))


def test_reject_empty_file():
    with pytest.raises(ValidationError, match="empty"):
        validate_csv_upload(_make_upload("", "empty.csv"))


def test_reject_missing_columns():
    with pytest.raises(ValidationError, match="Missing required NSL-KDD columns"):
        validate_csv_upload(_make_upload("duration,protocol_type,service,flag\n0,tcp,http,SF\n", "bad.csv"))


def test_reject_non_numeric_value():
    row = dict(PRESET_EXAMPLES["normal_http"]["data"])
    row["src_bytes"] = "not_a_number"
    csv_text = pd.DataFrame([row])[FEATURE_COLUMNS].to_csv(index=False)
    with pytest.raises(ValidationError, match="must be numeric"):
        validate_csv_upload(_make_upload(csv_text, "nan.csv"))


def test_manual_record_validation_and_missing_field():
    valid = PRESET_EXAMPLES["probe_scan"]["data"]
    df = validate_manual_record(valid)
    assert len(df) == 1
    assert df.loc[0, "flag"] == "REJ"

    incomplete = dict(valid)
    incomplete.pop("duration")
    with pytest.raises(ValidationError, match="duration"):
        validate_manual_record(incomplete)

"""Strict validation for CSV uploads and manual single-record submissions."""

from __future__ import annotations

import csv
import io
from typing import Tuple

import numpy as np
import pandas as pd

from app.services.labeled_csv import summarize_labeled
from ml.preprocess import CATEGORICAL_COLUMNS, FEATURE_COLUMNS, NUMERIC_COLUMNS, RAW_COLUMNS

ALLOWED_EXTENSIONS = {".csv", ".txt"}
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_UPLOAD_ROWS = 5000


class ValidationError(ValueError):
    """Raised when uploaded CSV or manual record input fails validation."""


def _validate_and_coerce_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Validate column presence, types, missing values, and infinities."""
    if df.empty:
        raise ValidationError("The submitted data contains 0 records.")

    if len(df) > MAX_UPLOAD_ROWS:
        raise ValidationError(
            f"Too many rows ({len(df)}). Please upload at most {MAX_UPLOAD_ROWS} records per batch."
        )

    missing_cols = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing_cols:
        preview = ", ".join(missing_cols[:8])
        extra = f" (and {len(missing_cols) - 8} more)" if len(missing_cols) > 8 else ""
        raise ValidationError(f"Missing required NSL-KDD columns: {preview}{extra}.")

    clean = df[FEATURE_COLUMNS].copy()

    # Validate categorical fields
    for col in CATEGORICAL_COLUMNS:
        series = clean[col].astype(str).str.strip()
        bad_mask = clean[col].isna() | (series == "") | (series.str.lower() == "nan")
        if bad_mask.any():
            first_row = int(bad_mask.idxmax()) + 1
            raise ValidationError(f"Column '{col}' has a missing or empty value at row {first_row}.")
        clean[col] = series

    # Validate numeric fields
    for col in NUMERIC_COLUMNS:
        coerced = pd.to_numeric(clean[col], errors="coerce")
        if coerced.isna().any():
            first_row = int(coerced.isna().idxmax()) + 1
            bad_val = clean[col].iloc[first_row - 1]
            raise ValidationError(
                f"Column '{col}' must be numeric (found '{bad_val}' at row {first_row})."
            )
        if np.isinf(coerced.to_numpy(dtype=float)).any():
            first_row = int(np.argmax(np.isinf(coerced.to_numpy(dtype=float)))) + 1
            raise ValidationError(f"Column '{col}' contains an infinite value at row {first_row}.")
        clean[col] = coerced.astype(float)

    return clean.reset_index(drop=True)


def validate_csv_upload(file_storage) -> Tuple[pd.DataFrame | dict, str]:
    """Return model inputs for NSL-KDD or a summary for supported labeled files."""
    if file_storage is None or not file_storage.filename:
        raise ValidationError("Please choose a CSV file to upload.")

    filename = file_storage.filename.strip()
    lower = filename.lower()
    if not any(lower.endswith(ext) for ext in ALLOWED_EXTENSIONS):
        raise ValidationError("Only .csv or .txt files are supported.")

    raw_bytes = file_storage.read()
    if not raw_bytes:
        raise ValidationError("The uploaded file is empty.")
    if len(raw_bytes) > MAX_FILE_BYTES:
        raise ValidationError("File is too large. Maximum allowed size is 5 MB.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError("File must be UTF-8 encoded text.") from exc

    stripped = text.strip()
    if not stripped:
        raise ValidationError("The uploaded file contains only blank lines.")

    try:
        summary = summarize_labeled(stripped)
    except (csv.Error, ValueError) as exc:
        raise ValidationError(str(exc)) from exc
    if summary is not None:
        return summary, filename

    first_line = stripped.splitlines()[0]
    first_cells = [c.strip().lower() for c in first_line.split(",")]
    has_header = "protocol_type" in first_cells and "service" in first_cells and "flag" in first_cells

    try:
        if has_header:
            df = pd.read_csv(io.StringIO(stripped))
            df.columns = [str(c).strip() for c in df.columns]
            # Drop label/difficulty if accidentally included in upload
            for drop_col in ("label", "difficulty", "attack_category"):
                if drop_col in df.columns:
                    df = df.drop(columns=[drop_col])
        else:
            df_raw = pd.read_csv(io.StringIO(stripped), header=None)
            ncols = df_raw.shape[1]
            if ncols == 41:
                df_raw.columns = FEATURE_COLUMNS
            elif ncols == 42:
                df_raw.columns = FEATURE_COLUMNS + ["label"]
                df_raw = df_raw.drop(columns=["label"])
            elif ncols == 43:
                df_raw.columns = RAW_COLUMNS
                df_raw = df_raw.drop(columns=["label", "difficulty"])
            else:
                raise ValidationError(
                    f"Unsupported CSV format ({ncols} columns). Use the NSL-KDD sample (41 features), a labeled IP report or a labeled traffic file."
                )
            df = df_raw
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError(f"Could not parse CSV file: {exc}") from exc

    clean_df = _validate_and_coerce_dataframe(df)
    return clean_df, filename


def validate_manual_record(payload: dict) -> pd.DataFrame:
    """Validate a single JSON/form dictionary representing one NSL-KDD record."""
    if not isinstance(payload, dict):
        raise ValidationError("Invalid record payload; expected a JSON object.")

    row = {}
    for col in FEATURE_COLUMNS:
        if col not in payload or payload[col] is None or str(payload[col]).strip() == "":
            raise ValidationError(f"Field '{col}' is required.")
        row[col] = payload[col]

    df = pd.DataFrame([row])
    return _validate_and_coerce_dataframe(df)

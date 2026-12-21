"""Unit tests for dataset preprocessing, label normalization, and cleaning."""

import numpy as np
import pandas as pd
import pytest

from aegis.detection.preprocessing import (
    CICIDSPreprocessor,
    generate_synthetic_cicids_dataframe,
    normalize_column_name,
    normalize_label,
)


def test_column_name_normalization():
    """Verify standard CIC-IDS2017 messy column names are converted to clean snake_case."""
    assert normalize_column_name(" Destination Port ") == "destination_port"
    assert normalize_column_name("Flow Bytes/s") == "flow_bytes_per_s"
    assert normalize_column_name("Total Length of Fwd Packets") == "total_length_of_fwd_packets"
    assert normalize_column_name("Fwd Header Length.1") == "fwd_header_length_1"
    assert normalize_column_name("Init_Win_bytes_forward") == "init_win_bytes_forward"


def test_label_normalization():
    """Verify diverse attack labels normalize to standard classes."""
    assert normalize_label("BENIGN") == "BENIGN"
    assert normalize_label("benign") == "BENIGN"
    assert normalize_label("DoS Hulk") == "DoS"
    assert normalize_label("DoS GoldenEye") == "DoS"
    assert normalize_label("DoS slowloris") == "DoS"
    assert normalize_label("DDoS") == "DDoS"
    assert normalize_label("PortScan") == "PortScan"
    assert normalize_label("FTP-Patator") == "BruteForce"
    assert normalize_label("SSH-Patator") == "BruteForce"
    assert normalize_label("Bot") == "Botnet"
    assert normalize_label("Web Attack – Brute Force") == "WebAttack"
    assert normalize_label("Infiltration") == "Infiltration"
    assert normalize_label("Heartbleed") == "Heartbleed"
    assert normalize_label("Web Attack ï¿½ Brute Force") == "WebAttack"
    assert normalize_label("Web Attack ï¿½ XSS") == "WebAttack"
    assert normalize_label("Web Attack ï¿½ Sql Injection") == "WebAttack"
    assert normalize_label(None) == "BENIGN"


def test_synthetic_dataframe_generation():
    """Verify synthetic network flow generator creates valid feature sets."""
    df = generate_synthetic_cicids_dataframe(n_samples=100, random_state=42)
    assert len(df) == 100
    assert "label" in df.columns
    assert "destination_port" in df.columns
    assert "flow_duration" in df.columns
    assert set(df["label"]).issubset({"BENIGN", "DoS", "PortScan", "BruteForce", "Botnet", "WebAttack", "DDoS"})


def test_preprocessor_pipeline_cleaning():
    """Verify preprocessor handles NaNs, infinities, duplicates, and constants."""
    raw_data = {
        " Destination Port ": [80, 80, 443, 443],
        " Flow Duration ": [1000.0, 1000.0, np.inf, np.nan],
        " Constant Col ": [0.0, 0.0, 0.0, 0.0],
        " Source IP ": ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.3"],
        " Label ": ["BENIGN", "BENIGN", "DoS Hulk", "PortScan"],
    }
    df = pd.DataFrame(raw_data)
    preprocessor = CICIDSPreprocessor(raw_dir="data/raw", processed_dir="data/processed")

    cleaned_df = preprocessor.clean_dataframe(df)
    # Duplicate first row should be removed
    assert len(cleaned_df) == 3
    assert "label" in cleaned_df.columns
    assert cleaned_df["label"].tolist() == ["BENIGN", "DoS", "PortScan"]

    X, y, meta = preprocessor.extract_features_and_labels(cleaned_df, drop_constants=True)
    assert "constant_col" not in X.columns
    assert "source_ip" not in X.columns
    assert "source_ip" in meta.columns
    assert len(X) == 3
    assert len(y) == 3

"""Unit tests for Behavioral Anomaly Detection (Isolation Forest + PyTorch Autoencoder)."""

import tempfile
import numpy as np
import pandas as pd
import pytest

from aegis.detection.anomaly import AnomalyDetectionEngine, PyTorchAutoencoderNet
from aegis.detection.preprocessing import generate_synthetic_cicids_dataframe


@pytest.fixture
def benign_and_attack_data():
    """Deterministic synthetic dataset separated into benign and attack subsets."""
    df = generate_synthetic_cicids_dataframe(n_samples=300, random_state=42)
    feature_cols = [c for c in df.columns if c != "label"]
    X_benign = df[df["label"] == "BENIGN"][feature_cols].copy()
    X_attack = df[df["label"] != "BENIGN"][feature_cols].copy()
    return X_benign, X_attack


def test_autoencoder_architecture():
    """Verify PyTorch Autoencoder forward pass preservation of dimensions."""
    import torch

    net = PyTorchAutoencoderNet(input_dim=15, latent_dim=6)
    x = torch.randn(8, 15)
    recon = net(x)
    assert recon.shape == (8, 15)


def test_anomaly_engine_training_on_benign_only(benign_and_attack_data):
    """Verify anomaly engine trains strictly on benign traffic and scores samples."""
    X_benign, X_attack = benign_and_attack_data
    engine = AnomalyDetectionEngine(
        autoencoder_weight=0.5,
        isoforest_weight=0.5,
        anomaly_threshold=0.60,
        random_state=42,
    )
    engine.fit_benign(X_benign, epochs=10, batch_size=32)
    assert engine._is_fitted is True

    # Compute scores
    if_scores, ae_scores, fused_scores = engine.score_samples(X_benign)
    assert len(fused_scores) == len(X_benign)
    assert np.all((fused_scores >= 0.0) & (fused_scores <= 1.0))
    assert np.all((if_scores >= 0.0) & (if_scores <= 1.0))
    assert np.all((ae_scores >= 0.0) & (ae_scores <= 1.0))


def test_anomaly_single_event_reconstruction_explanation(benign_and_attack_data):
    """Verify single event inference provides top reconstruction errors."""
    X_benign, X_attack = benign_and_attack_data
    engine = AnomalyDetectionEngine(anomaly_threshold=0.60, random_state=42)
    engine.fit_benign(X_benign, epochs=10)

    single_row = X_attack.iloc[0].to_dict()
    result = engine.predict_single(single_row, top_k_features=3)

    assert 0.0 <= result.fused_score <= 1.0
    assert 0.0 <= result.autoencoder_score <= 1.0
    assert 0.0 <= result.isolation_forest_score <= 1.0
    assert isinstance(result.is_anomaly, bool)
    assert len(result.top_reconstruction_errors) <= 3
    if result.top_reconstruction_errors:
        assert isinstance(result.top_reconstruction_errors[0].feature_name, str)
        assert result.top_reconstruction_errors[0].score >= 0.0


def test_anomaly_threshold_calibration(benign_and_attack_data):
    """Verify empirical threshold calibration on validation set."""
    X_benign, _ = benign_and_attack_data
    engine = AnomalyDetectionEngine(random_state=42)
    engine.fit_benign(X_benign[:150], epochs=10)

    calibrated = engine.calibrate_threshold_from_benign_validation(X_benign[150:], target_fpr=0.05)
    assert 0.0 <= calibrated <= 1.0
    assert engine.anomaly_threshold == calibrated


def test_anomaly_save_and_load(benign_and_attack_data):
    """Verify saving and loading of anomaly models and scalers."""
    X_benign, _ = benign_and_attack_data
    engine = AnomalyDetectionEngine(random_state=42)
    engine.fit_benign(X_benign, epochs=10)

    with tempfile.TemporaryDirectory() as tmp_dir:
        engine.save(tmp_dir)
        loaded = AnomalyDetectionEngine.load(tmp_dir)

        assert loaded._is_fitted is True
        assert loaded.feature_names == engine.feature_names
        _, _, orig_fused = engine.score_samples(X_benign[:5])
        _, _, loaded_fused = loaded.score_samples(X_benign[:5])
        assert np.allclose(orig_fused, loaded_fused, atol=1e-4)

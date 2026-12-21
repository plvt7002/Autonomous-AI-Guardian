"""Audit and validation unit tests for AEGIS Phase 2 Detection Engine."""

import json
from pathlib import Path
import numpy as np
import pytest

from aegis.detection.anomaly import AnomalyDetectionEngine
from aegis.detection.inference import AegisDetectionEngine
from aegis.detection.preprocessing import IDENTIFIER_COLUMNS, generate_synthetic_cicids_dataframe
from aegis.detection.schemas import DetectionVerdict
from aegis.detection.supervised import SupervisedAttackClassifier


def test_audit_no_identifier_or_label_leakage():
    """AUDIT 2 & 7: Verify that no label, IP, or identifier columns appear in model feature names."""
    df = generate_synthetic_cicids_dataframe(n_samples=50, random_state=42)
    feature_cols = [c for c in df.columns if c != "label"]

    for col in feature_cols:
        assert col not in IDENTIFIER_COLUMNS, f"Leaked identifier column found in features: {col}"
        assert "label" not in col.lower()
        assert "target" not in col.lower()
        assert "ip" not in col.lower()


def test_audit_score_fusion_direction_and_determinism():
    """AUDIT 6: Verify score fusion is monotonic, higher=more anomalous, and deterministic."""
    df = generate_synthetic_cicids_dataframe(n_samples=200, random_state=42)
    feature_cols = [c for c in df.columns if c != "label"]
    X_benign = df[df["label"] == "BENIGN"][feature_cols].copy()

    engine = AnomalyDetectionEngine(autoencoder_weight=0.5, isoforest_weight=0.5, random_state=42)
    engine.fit_benign(X_benign, epochs=10)

    # Normal sample (mean of benign)
    normal_sample = X_benign.mean().to_dict()
    res_normal = engine.predict_single(normal_sample)

    # Highly anomalous sample (100x values on all features)
    extreme_sample = {k: v * 50.0 for k, v in normal_sample.items()}
    res_extreme = engine.predict_single(extreme_sample)

    # Scores must be bounded [0, 1]
    assert 0.0 <= res_normal.fused_score <= 1.0
    assert 0.0 <= res_extreme.fused_score <= 1.0

    # Extreme anomaly must have strictly higher anomaly score than normal sample
    assert res_extreme.fused_score > res_normal.fused_score
    assert res_extreme.autoencoder_score > res_normal.autoencoder_score
    assert res_extreme.isolation_forest_score >= res_normal.isolation_forest_score

    # Determinism: repeated evaluations produce identical score
    res_normal_repeat = engine.predict_single(normal_sample)
    assert res_normal.fused_score == res_normal_repeat.fused_score


def test_audit_model_artifacts_loading():
    """AUDIT 9: Verify all saved artifacts in models/ directory load cleanly and preserve feature order."""
    models_dir = Path("models")
    if not (models_dir / "supervised_meta.json").exists():
        pytest.skip("Models directory not yet populated with trained artifacts.")

    # 1. Load Supervised Classifier from disk
    sup = SupervisedAttackClassifier.load(models_dir)
    assert sup._is_fitted is True
    assert len(sup.feature_names) > 0
    assert len(sup.label_encoder.classes_) > 1

    # 2. Load Anomaly Engine from disk
    anom = AnomalyDetectionEngine.load(models_dir)
    assert anom._is_fitted is True
    assert anom.autoencoder is not None
    assert anom.scaler is not None
    assert anom.feature_names == sup.feature_names

    # 3. Load Unified AegisDetectionEngine
    unified = AegisDetectionEngine.load_from_models_dir(models_dir)
    assert unified.is_ready is True
    assert unified.feature_names == sup.feature_names

    # 4. Verify evaluation metrics provenance
    with open(models_dir / "evaluation_metrics.json", "r") as f:
        metrics = json.load(f)
    assert "supervised" in metrics
    assert "feature_names" in metrics


def test_audit_no_fabricated_explanations():
    """AUDIT 8: Verify explanations are calculated dynamically from features and residuals, not static strings."""
    models_dir = Path("models")
    if not (models_dir / "anomaly_meta.json").exists():
        pytest.skip("Models not trained yet.")

    engine = AegisDetectionEngine.load_from_models_dir(models_dir)

    # 1. Test Autoencoder Reconstruction Explanations
    # Event with an extreme spike on a specific feature
    target_spike_feature = engine.feature_names[0]  # destination_port
    event_with_spike = {feat: 10.0 for feat in engine.feature_names}
    event_with_spike[target_spike_feature] = 999999.0

    anom_res = engine.anomaly.predict_single(event_with_spike)
    assert len(anom_res.top_reconstruction_errors) > 0
    top_anom_feat = anom_res.top_reconstruction_errors[0].feature_name
    assert top_anom_feat == target_spike_feature
    assert anom_res.top_reconstruction_errors[0].score > 100.0

    # 2. Test Supervised SHAP Explanations
    sup_res = engine.supervised.predict_single(event_with_spike)
    assert len(sup_res.top_features) > 0
    for feat_exp in sup_res.top_features:
        assert feat_exp.feature_name in engine.feature_names
        assert isinstance(feat_exp.score, float)
        assert "SHAP" in feat_exp.description or "importance" in feat_exp.description

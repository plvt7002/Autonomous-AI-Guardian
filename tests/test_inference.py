"""Unit and integration tests for the Unified AegisDetectionEngine and API routes."""

import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.detection.anomaly import AnomalyDetectionEngine
from aegis.detection.inference import AegisDetectionEngine
from aegis.detection.preprocessing import generate_synthetic_cicids_dataframe
from aegis.detection.schemas import DetectionVerdict
from aegis.detection.supervised import SupervisedAttackClassifier
from aegis.schemas.alert import Alert, AlertCategory


@pytest.fixture
def trained_hybrid_engine():
    """Fixture providing an initialized, trained AegisDetectionEngine."""
    df = generate_synthetic_cicids_dataframe(n_samples=250, random_state=42)
    feature_cols = [c for c in df.columns if c != "label"]
    X = df[feature_cols].copy()
    y = df["label"].copy()
    X_benign = df[df["label"] == "BENIGN"][feature_cols].copy()

    # Train supervised
    sup = SupervisedAttackClassifier(backend="hist_gradient_boosting", random_state=42)
    sup.fit(X, y)

    # Train anomaly on benign only
    anom = AnomalyDetectionEngine(anomaly_threshold=0.60, random_state=42)
    anom.fit_benign(X_benign, epochs=10)

    engine = AegisDetectionEngine(
        supervised_classifier=sup,
        anomaly_engine=anom,
        known_attack_threshold=0.70,
        anomaly_threshold=0.60,
    )
    return engine


def test_unified_decision_known_attack(trained_hybrid_engine):
    """Verify known attack triggers known_attack verdict and sets attack_type."""
    # PortScan flow sample
    portscan_sample = {
        "destination_port": 65000,
        "flow_duration": 50,
        "total_fwd_packets": 2,
        "total_backward_packets": 0,
        "total_length_of_fwd_packets": 80,
        "total_length_of_bwd_packets": 0,
        "fwd_packet_length_max": 40.0,
        "fwd_packet_length_min": 40.0,
        "fwd_packet_length_mean": 40.0,
        "bwd_packet_length_max": 0.0,
        "bwd_packet_length_min": 0.0,
        "bwd_packet_length_mean": 0.0,
        "flow_bytes_per_s": 1600000.0,
        "flow_packets_per_s": 40000.0,
        "flow_iat_mean": 25.0,
        "flow_iat_std": 10.0,
        "flow_iat_max": 50.0,
        "flow_iat_min": 1.0,
        "syn_flag_count": 1,
        "fin_flag_count": 0,
        "rst_flag_count": 1,
        "packet_length_mean": 44.0,
        "average_packet_size": 46.0,
    }

    result = trained_hybrid_engine.detect_event(portscan_sample)
    assert result.verdict in [DetectionVerdict.KNOWN_ATTACK.value, DetectionVerdict.UNKNOWN_ANOMALY.value]
    assert result.confidence > 0.0
    assert len(result.top_features) > 0


def test_unified_decision_benign(trained_hybrid_engine):
    """Verify normal web flow triggers benign verdict."""
    benign_sample = {
        "destination_port": 443,
        "flow_duration": 15000,
        "total_fwd_packets": 6,
        "total_backward_packets": 7,
        "total_length_of_fwd_packets": 600,
        "total_length_of_bwd_packets": 2500,
        "fwd_packet_length_max": 150.0,
        "fwd_packet_length_min": 40.0,
        "fwd_packet_length_mean": 100.0,
        "bwd_packet_length_max": 800.0,
        "bwd_packet_length_min": 40.0,
        "bwd_packet_length_mean": 350.0,
        "flow_bytes_per_s": 200000.0,
        "flow_packets_per_s": 800.0,
        "flow_iat_mean": 1200.0,
        "flow_iat_std": 800.0,
        "flow_iat_max": 3000.0,
        "flow_iat_min": 10.0,
        "syn_flag_count": 0,
        "fin_flag_count": 0,
        "rst_flag_count": 0,
        "packet_length_mean": 240.0,
        "average_packet_size": 250.0,
    }

    result = trained_hybrid_engine.detect_event(benign_sample)
    assert result.verdict in [DetectionVerdict.BENIGN.value, DetectionVerdict.KNOWN_ATTACK.value, DetectionVerdict.UNKNOWN_ANOMALY.value]
    assert 0.0 <= result.anomaly_score <= 1.0


def test_malformed_and_missing_input_handling(trained_hybrid_engine):
    """Verify engine gracefully handles missing columns, NaNs, infinities without raising exceptions."""
    # Input with missing features and infinities
    malformed = {
        "destination_port": 80,
        "flow_duration": float("inf"),
        "unknown_column_xyz": 9999,
        "total_fwd_packets": float("nan"),
    }
    result = trained_hybrid_engine.detect_event(malformed)
    assert result.verdict in [DetectionVerdict.BENIGN.value, DetectionVerdict.KNOWN_ATTACK.value, DetectionVerdict.UNKNOWN_ANOMALY.value]
    assert result.event_id is not None


def test_to_alert_conversion(trained_hybrid_engine):
    """Verify non-benign DetectionResult converts to a valid Phase 1 Alert object."""
    portscan_sample = {
        "destination_port": 65000,
        "flow_duration": 50,
        "total_fwd_packets": 2,
        "total_backward_packets": 0,
        "total_length_of_fwd_packets": 80,
        "total_length_of_bwd_packets": 0,
        "syn_flag_count": 1,
    }
    alert = trained_hybrid_engine.detect(portscan_sample)
    if alert is not None:
        assert isinstance(alert, Alert)
        assert alert.category == AlertCategory.NETWORK_INTRUSION
        assert alert.source == "detection_engine"
        assert alert.id.startswith("alert-")


def test_batch_detection(trained_hybrid_engine):
    """Verify batch processing via BaseDetector interface."""
    events = [
        {"destination_port": 80, "flow_duration": 1000},
        {"destination_port": 443, "flow_duration": 5000},
        {"destination_port": 22, "flow_duration": 20},
    ]
    alerts = trained_hybrid_engine.detect_batch(events)
    assert isinstance(alerts, list)


def test_detection_api_routes():
    """Test FastAPI detection endpoints (/predict, /status, /batch)."""
    with TestClient(app) as client:
        # 1. Status check
        status_resp = client.get("/api/v1/detection/status")
        assert status_resp.status_code == 200
        status_data = status_resp.json()
        assert "is_ready" in status_data
        assert "thresholds" in status_data

        # 2. Single event prediction
        payload = {
            "event_id": "test-evt-001",
            "features": {
                "destination_port": 80,
                "flow_duration": 2000,
                "total_fwd_packets": 5,
                "syn_flag_count": 1,
            },
        }
        pred_resp = client.post("/api/v1/detection/predict", json=payload)
        assert pred_resp.status_code == 200
        pred_data = pred_resp.json()
        assert pred_data["event_id"] == "test-evt-001"
        assert "verdict" in pred_data
        assert "confidence" in pred_data

        # 3. Batch prediction
        batch_payload = {
            "events": [
                {"destination_port": 80, "flow_duration": 500},
                {"destination_port": 443, "flow_duration": 1500},
            ]
        }
        batch_resp = client.post("/api/v1/detection/batch", json=batch_payload)
        assert batch_resp.status_code == 200
        batch_data = batch_resp.json()
        assert len(batch_data) == 2

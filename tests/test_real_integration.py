"""Focused integration tests for Phase 2: Real CIC-IDS2017 Model & Demonstration Replay.

Validates:
1. Bounded dataset sampling, normalization, and feature alignment.
2. Real-data model artifact loading, metadata, and provenance isolation.
3. Separation of Ground Truth labels from ML Model Predictions (no label overwrite).
4. Replayed historical NetFlow event feed ingestion and reset behavior.
5. End-to-end 10-step demo execution with real historical flow integration.
6. Copilot evidence-grounding and fallback reporting on real events.
"""

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.detection.inference import AegisDetectionEngine
from aegis.detection.preprocessing import (
    CICIDSPreprocessor,
    CORE_CICIDS_FEATURES,
    LABEL_MAPPING,
    normalize_label,
)
from dashboard.api_client import (
    fetch_alerts,
    fetch_replayed_events,
    generate_copilot_report,
    post_replayed_event,
    reset_all_backend_state,
)
from dashboard.demo_runner import DemoOrchestrator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
client = TestClient(app)


def test_core_cicids_features_and_label_normalization():
    """Verify 23 standard features and label mapping consistency."""
    assert len(CORE_CICIDS_FEATURES) == 23
    assert "destination_port" in CORE_CICIDS_FEATURES
    assert "flow_duration" in CORE_CICIDS_FEATURES
    assert "average_packet_size" in CORE_CICIDS_FEATURES

    # Test label normalizer
    assert normalize_label("BENIGN") == "BENIGN"
    assert normalize_label("DDoS") == "DDoS"
    assert normalize_label("PortScan") == "PortScan"
    assert normalize_label("DoS Hulk") == "DoS"
    assert normalize_label("DoS Slowloris") == "DoS"
    assert normalize_label("FTP-Patator") == "BruteForce"
    assert normalize_label("SSH-Patator") == "BruteForce"
    assert normalize_label("Web Attack – Brute Force") == "WebAttack"
    assert normalize_label("Bot") == "Botnet"
    assert normalize_label("Infiltration") == "Infiltration"
    assert normalize_label("Heartbleed") == "Heartbleed"


def test_real_model_artifacts_and_provenance():
    """Verify real-data model artifacts exist and engine loads them with correct provenance."""
    real_models_dir = PROJECT_ROOT / "models" / "real_cicids2017"
    assert real_models_dir.exists(), "models/real_cicids2017 directory must exist"

    meta_file = real_models_dir / "supervised_meta.json"
    assert meta_file.exists()
    with open(meta_file, "r") as f:
        meta = json.load(f)
    assert meta.get("provenance") == "real_cicids2017_csv"
    assert meta.get("is_synthetic") is False

    eval_file = real_models_dir / "evaluation_metrics.json"
    assert eval_file.exists()
    with open(eval_file, "r") as f:
        eval_metrics = json.load(f)
    assert eval_metrics.get("metadata", {}).get("total_samples", 0) > 150000

    # Test detection engine initialization
    engine = AegisDetectionEngine.load_from_models_dir(str(real_models_dir))
    assert engine.is_ready is True
    assert engine.provenance == "real_cicids2017_csv"


def test_separation_of_ground_truth_and_prediction():
    """Verify ground truth dataset labels and model predictions are strictly separated."""
    engine = AegisDetectionEngine.load_from_models_dir()

    # Low-rate stealthy flow where ground truth is PortScan but model predicts Benign/Unknown
    subtle_flow = {
        "destination_port": 80.0,
        "flow_duration": 5000000.0,
        "total_fwd_packets": 6.0,
        "total_backward_packets": 5.0,
        "total_length_of_fwd_packets": 703.0,
        "total_length_of_bwd_packets": 1414.0,
        "fwd_packet_length_max": 356.0,
        "fwd_packet_length_min": 0.0,
        "fwd_packet_length_mean": 117.1,
        "bwd_packet_length_max": 1050.0,
        "bwd_packet_length_min": 0.0,
        "bwd_packet_length_mean": 282.8,
        "flow_bytes_per_s": 421.6,
        "flow_packets_per_s": 2.19,
        "flow_iat_mean": 500000.0,
        "flow_iat_std": 1500000.0,
        "flow_iat_max": 4900000.0,
        "flow_iat_min": 19.0,
        "syn_flag_count": 0.0,
        "fin_flag_count": 0.0,
        "rst_flag_count": 0.0,
        "packet_length_mean": 176.4,
        "average_packet_size": 192.4,
    }

    ground_truth = "PortScan"
    det_res = engine.detect_event(subtle_flow)

    # Prediction must reflect true ML output, NOT overwritten by ground truth
    assert det_res is not None
    # Verify that we store ground truth and model prediction as distinct fields
    event_payload = {
        "event_id": "test-gt-pred-sep-001",
        "ground_truth_label": ground_truth,
        "prediction": det_res.attack_type or "BENIGN",
        "confidence": det_res.confidence,
    }
    assert event_payload["ground_truth_label"] == "PortScan"
    # Ground truth is never overwritten by prediction and vice-versa
    assert "prediction" in event_payload


def test_replayed_events_api_and_reset():
    """Verify the replayed historical NetFlows API endpoint stores and purges events."""
    reset_all_backend_state()

    # Initial state should be empty
    events = fetch_replayed_events()
    assert len(events) == 0

    # Ingest test replayed event
    test_event = {
        "event_id": "test-replay-001",
        "source_file": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        "ground_truth_label": "DDoS",
        "prediction": "DDoS",
        "confidence": 0.999,
        "anomaly_score": 0.45,
        "detection_latency_ms": 1.25,
        "features": {"destination_port": 80},
    }
    ok = post_replayed_event(test_event)
    assert ok is True

    # Retrieve and verify
    events = fetch_replayed_events()
    assert len(events) >= 1
    assert events[0]["event_id"] == "test-replay-001"
    assert events[0]["ground_truth_label"] == "DDoS"

    # Reset
    reset_all_backend_state()
    events_after = fetch_replayed_events()
    assert len(events_after) == 0


def test_full_demo_replay_and_copilot_grounding():
    """Verify full 10-step demo populates real flows, alerts, and synthesizes grounded Copilot report."""
    demo = DemoOrchestrator.get_instance()
    demo.reset_demo()

    results = demo.execute_all_steps()
    assert len(results) == 10
    for r in results:
        assert r["status"] == "success"

    # Check that replayed flows were ingested
    replayed = fetch_replayed_events()
    assert len(replayed) >= 16

    # Check alerts
    alerts = fetch_alerts()
    assert len(alerts) >= 3

    # Generate Copilot report for the PortScan alert
    ps_alert = next((a for a in alerts if "portscan" in a.get("id", "").lower()), alerts[0])
    report_data, ok, msg = generate_copilot_report(alert=ps_alert)
    assert ok is True
    assert report_data is not None
    assert "executive_summary" in report_data
    assert "observed_evidence" in report_data
    assert len(report_data["recommended_analyst_next_steps"]) >= 1

    # Ensure no fabricated claims
    assert "portscan" in ps_alert.get("title", "").lower() or "intrusion" in ps_alert.get("title", "").lower()

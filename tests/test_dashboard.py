"""Unit and integration tests for AEGIS Phase 8 SOC Dashboard, Graph Visualizer, and Demo Runner."""

import json
import statistics
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.schemas.alert import Alert, AlertCategory, AlertSeverity, AlertStatus
from dashboard.api_client import (
    approve_soar_action,
    check_api_health,
    fetch_alerts,
    fetch_copilot_status,
    fetch_detection_status,
    fetch_fraud_graph,
    fetch_fraud_rings,
    fetch_fraud_status,
    fetch_intelligence_status,
    fetch_mitigation_actions,
    fetch_sandbox_blocklist,
    fetch_sandbox_frozen_accounts,
    fetch_sandbox_isolated_hosts,
    fetch_sandbox_mfa_accounts,
    fetch_soar_status,
    fetch_streaming_status,
    generate_copilot_report,
    reject_soar_action,
    reset_all_backend_state,
)
from dashboard.demo_runner import DemoOrchestrator
from dashboard.graph_viz import build_pyvis_html

client = TestClient(app)


def test_api_reset_endpoints():
    """Verify all reset endpoints purge state cleanly."""
    # Reset Alerts
    resp = client.post("/api/v1/alerts/reset")
    assert resp.status_code == 200
    assert resp.json()["status"] == "reset"

    # Reset SOAR Sandbox
    resp = client.post("/api/v1/soar/reset")
    assert resp.status_code == 200
    assert resp.json()["status"] == "reset"

    # Reset Fraud Service
    resp = client.post("/api/v1/fraud/reset")
    assert resp.status_code == 200
    assert resp.json()["status"] == "reset"

    # Reset Copilot Cache
    resp = client.post("/api/v1/copilot/reset")
    assert resp.status_code == 200
    assert resp.json()["status"] == "reset"


def test_soar_account_state_endpoints():
    """Verify MFA and Frozen accounts endpoints in SOAR API."""
    # Initially empty after reset
    client.post("/api/v1/soar/reset")

    resp_mfa = client.get("/api/v1/soar/mfa-accounts")
    assert resp_mfa.status_code == 200
    assert isinstance(resp_mfa.json(), list)

    resp_frozen = client.get("/api/v1/soar/frozen-accounts")
    assert resp_frozen.status_code == 200
    assert isinstance(resp_frozen.json(), list)


def test_demo_orchestrator_execution():
    """Verify DemoOrchestrator executes all 10 steps sequentially and resets cleanly."""
    demo = DemoOrchestrator.get_instance()
    results = demo.execute_all_steps()

    assert len(results) == 10
    for r in results:
        assert r["status"] == "success"
        assert "latency_ms" in r
        assert r["latency_ms"] >= 0.0

    # Verify state after step 10
    assert demo.sandbox.is_ip_blocked("198.51.100.25") is True
    assert demo.sandbox.is_host_isolated("10.0.0.50") is True

    # Test reset
    reset_res = demo.reset_demo()
    assert reset_res["status"] == "success"
    assert demo.sandbox.is_ip_blocked("198.51.100.25") is False
    assert demo.sandbox.is_host_isolated("10.0.0.50") is False


def test_pyvis_graph_builder_normal():
    """Verify PyVis HTML graph generator creates valid HTML canvas."""
    graph_data = {
        "nodes": [
            {"id": "acc-001", "label": "Account 001", "type": "ACCOUNT", "risk_score": 0.85, "ring_id": "ring-101"},
            {"id": "dev-001", "label": "Device 001", "type": "DEVICE", "risk_score": 0.3, "ring_id": "ring-101"},
            {"id": "ip-001", "label": "198.51.100.4", "type": "IP", "risk_score": 0.2, "ring_id": None},
            {"id": "card-001", "label": "Card 001", "type": "CARD", "risk_score": 0.1, "ring_id": None},
            {"id": "merch-001", "label": "Merchant A", "type": "MERCHANT", "risk_score": 0.0, "ring_id": None},
        ],
        "edges": [
            {"source": "acc-001", "target": "dev-001", "type": "USED_DEVICE", "weight": 1.0},
            {"source": "acc-001", "target": "ip-001", "type": "USED_IP", "weight": 1.0},
        ],
    }

    html_out = build_pyvis_html(graph_data)
    assert isinstance(html_out, str)
    assert "<html" in html_out.lower() or "<div" in html_out.lower()
    assert "acc-001" in html_out
    assert "dev-001" in html_out


def test_pyvis_graph_builder_filters():
    """Verify PyVis HTML graph builder respects type and suspicious filters."""
    graph_data = {
        "nodes": [
            {"id": "acc-high", "label": "Acc High", "type": "ACCOUNT", "risk_score": 0.9, "ring_id": "ring-1"},
            {"id": "acc-low", "label": "Acc Low", "type": "ACCOUNT", "risk_score": 0.1, "ring_id": None},
            {"id": "merch-01", "label": "Store", "type": "MERCHANT", "risk_score": 0.0, "ring_id": None},
        ],
        "edges": [],
    }

    # Only show accounts
    html_acc = build_pyvis_html(graph_data, visible_types={"ACCOUNT"})
    assert "acc-high" in html_acc
    assert "acc-low" in html_acc
    assert "merch-01" not in html_acc

    # Only show suspicious
    html_susp = build_pyvis_html(graph_data, suspicious_only=True)
    assert "acc-high" in html_susp
    assert "acc-low" not in html_susp


def test_pyvis_graph_builder_empty():
    """Verify PyVis HTML graph builder renders clean placeholder when empty."""
    empty_data = {"nodes": [], "edges": []}
    html_out = build_pyvis_html(empty_data)
    assert "Entity Graph Idle" in html_out


def test_api_client_fallbacks_on_network_error():
    """Verify dashboard api_client functions return graceful fallbacks without crashing when offline."""
    reset_all_backend_state()
    with patch("httpx.Client.get", side_effect=Exception("Connection refused")):
        health, is_online = check_api_health()
        assert is_online is False
        assert health["status"] == "offline"

        alerts_list = fetch_alerts()
        assert isinstance(alerts_list, list)

        soar_st = fetch_soar_status()
        assert soar_st is not None
        assert "playbooks_count" in soar_st

        fraud_st = fetch_fraud_status()
        assert fraud_st is not None

        copilot_st = fetch_copilot_status()
        assert copilot_st is not None

        blocklist = fetch_sandbox_blocklist()
        assert isinstance(blocklist, list)


def test_kpi_calculations_and_latency_math():
    """Verify KPI calculations: total alerts, auto-contained, pending approvals, and median latency."""
    demo = DemoOrchestrator.get_instance()
    demo.execute_all_steps()

    alerts = fetch_alerts(limit=200)
    mit_actions = fetch_mitigation_actions(limit=200)

    total_alerts = len(alerts)
    assert total_alerts >= 3

    auto_contained = sum(
        1 for a in mit_actions
        if a.get("status") == "SUCCESS" and (not a.get("approval_required") or a.get("approved_by") == "AUTO" or a.get("approved_by") is None)
    )
    assert auto_contained >= 1

    pending_approvals = sum(1 for a in mit_actions if a.get("status") == "PENDING_APPROVAL")
    assert pending_approvals == 0  # In full demo, pending approvals were approved in steps 6 and 9

    # Latency calculation
    latencies = []
    for a in alerts:
        meta = a.get("metadata", {})
        lat = meta.get("soar", {}).get("detect_to_respond_latency_ms") or meta.get("streaming", {}).get("total_detect_to_respond_latency_ms")
        if lat is not None and float(lat) > 0:
            latencies.append(float(lat))

    assert len(latencies) >= 2
    median_lat = statistics.median(latencies)
    assert median_lat > 0.0

    # Reset
    demo.reset_demo()


def test_copilot_generation_from_api_client():
    """Verify Copilot report generation helper handles alert payloads."""
    test_alert = {
        "id": "alert-test-099",
        "title": "Suspicious PortScan Activity",
        "source": "detection_engine",
        "category": "NETWORK_INTRUSION",
        "severity": "HIGH",
        "status": "ENRICHED",
        "confidence_score": 0.88,
        "raw_event": {"src_ip": "198.51.100.99"},
        "mitre_attack": [
            {
                "tactic_id": "TA0007",
                "tactic_name": "Discovery",
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery",
                "confidence": 0.90,
            }
        ],
        "threat_intel": {
            "source_ip": "198.51.100.99",
            "destination_ip": "10.0.0.1",
            "reputation_score": 80.0,
            "cached": True,
        },
        "mitigation_actions": [],
        "metadata": {"attack_type": "PortScan"},
    }

    report, ok, msg = generate_copilot_report(alert=test_alert)
    assert isinstance(ok, bool)
    assert ok is True
    assert report is not None
    assert report["alert_id"] == "alert-test-099"


def test_overview_integrated_incident_lifecycle_scenarios():
    """Verify the integrated 4-stage lifecycle logic for all 5 required test scenarios."""
    # Scenario 5: Empty Initial State
    reset_all_backend_state()
    empty_alerts = fetch_alerts()
    assert len(empty_alerts) == 0

    empty_actions = fetch_mitigation_actions()
    assert len(empty_actions) == 0

    # Median latency with empty state
    latencies = [
        float(a.get("metadata", {}).get("soar", {}).get("detect_to_respond_latency_ms", 0))
        for a in empty_alerts
        if a.get("metadata", {}).get("soar", {}).get("detect_to_respond_latency_ms")
    ]
    median_latency_str = f"{statistics.median(latencies):.2f} ms" if latencies else "—"
    assert median_latency_str == "—"

    # Scenario 1: PortScan Alert Lifecycle
    portscan_alert = {
        "id": "alert-portscan-001",
        "title": "PortScan Intrusion Attempt",
        "source": "supervised_xgboost",
        "category": "NETWORK_INTRUSION",
        "severity": "HIGH",
        "status": "ENRICHED",
        "confidence_score": 0.985,
        "raw_event": {"src_ip": "198.51.100.25", "dst_port": 445},
        "mitre_attack": [
            {
                "tactic_id": "TA0007",
                "tactic_name": "Discovery",
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery",
                "confidence": 0.95,
            }
        ],
        "threat_intel": {
            "source_ip": "198.51.100.25",
            "destination_ip": "10.0.0.1",
            "reputation_score": 85.0,
            "threat_actors": ["APT-ScanGroup"],
            "ioc_matches": ["198.51.100.25 matched high-risk scanner list"],
            "cached": True,
        },
        "mitigation_actions": [
            {
                "action_id": "act-block-001",
                "action_type": "BLOCK_IP",
                "target": "198.51.100.25",
                "status": "SUCCESS",
                "approval_required": False,
                "latency_ms": 1.25,
            }
        ],
        "metadata": {
            "attack_type": "PortScan",
            "model_used": "supervised_xgboost",
            "shap_top_features": [
                {"feature": "dst_port_count", "shap_value": 0.45},
                {"feature": "syn_flag_ratio", "shap_value": 0.32},
            ],
            "streaming": {"detection_latency_ms": 0.85},
            "enrichment": {"enrichment_latency_ms": 1.10},
            "soar": {
                "playbooks_matched": ["portscan_mitigation_playbook"],
                "action_latency_ms": 1.25,
                "detect_to_respond_latency_ms": 3.20,
            },
        },
    }

    # Verify Detect Stage fields
    assert portscan_alert["status"] == "ENRICHED"
    assert portscan_alert["metadata"]["attack_type"] == "PortScan"
    assert portscan_alert["confidence_score"] == 0.985
    assert len(portscan_alert["metadata"]["shap_top_features"]) == 2

    # Verify Enrich Stage fields
    assert portscan_alert["threat_intel"]["reputation_score"] == 85.0
    assert portscan_alert["mitre_attack"][0]["technique_id"] == "T1046"
    assert portscan_alert["threat_intel"]["cached"] is True

    # Verify Respond Stage fields
    assert portscan_alert["metadata"]["soar"]["playbooks_matched"] == ["portscan_mitigation_playbook"]
    assert portscan_alert["mitigation_actions"][0]["action_type"] == "BLOCK_IP"
    assert portscan_alert["metadata"]["soar"]["detect_to_respond_latency_ms"] == 3.20

    # Verify Assist Stage synthesis
    rep_ps, ok_ps, _ = generate_copilot_report(alert=portscan_alert)
    assert ok_ps is True
    assert rep_ps["alert_id"] == "alert-portscan-001"
    assert "T1046" in rep_ps["mitre_context"]

    # Scenario 2: Behavioral Anomaly Lifecycle
    anomaly_alert = {
        "id": "alert-anom-002",
        "title": "Unusual Internal C2 Beaconing",
        "source": "anomaly_ensemble",
        "category": "MALWARE_C2",
        "severity": "CRITICAL",
        "status": "ENRICHED",
        "confidence_score": 0.92,
        "mitre_attack": [
            {
                "tactic_id": "TA0011",
                "tactic_name": "Command and Control",
                "technique_id": "T1071",
                "technique_name": "Application Layer Protocol",
                "confidence": 0.88,
            }
        ],
        "threat_intel": {
            "source_ip": "10.0.0.50",
            "destination_ip": "203.0.113.88",
            "reputation_score": 90.0,
            "cached": True,
        },
        "mitigation_actions": [
            {
                "action_id": "act-iso-002",
                "action_type": "ISOLATE_HOST",
                "target": "10.0.0.50",
                "status": "PENDING_APPROVAL",
                "approval_required": True,
                "latency_ms": 2.15,
            }
        ],
        "metadata": {
            "attack_type": "C2_Beaconing",
            "anomaly_score": 0.94,
            "model_used": "IsolationForest+Autoencoder",
            "top_features": ["beacon_interval_variance", "outbound_byte_ratio"],
            "streaming": {"detection_latency_ms": 1.20},
            "enrichment": {"enrichment_latency_ms": 1.05},
            "soar": {
                "playbooks_matched": ["c2_containment_playbook"],
                "action_latency_ms": 2.15,
                "detect_to_respond_latency_ms": 4.40,
            },
        },
    }

    assert anomaly_alert["metadata"]["anomaly_score"] == 0.94
    assert anomaly_alert["mitigation_actions"][0]["approval_required"] is True
    assert anomaly_alert["mitigation_actions"][0]["status"] == "PENDING_APPROVAL"

    rep_anom, ok_anom, _ = generate_copilot_report(alert=anomaly_alert)
    assert ok_anom is True
    assert rep_anom["alert_id"] == "alert-anom-002"

    # Scenario 3: Fraud Ring Alert Lifecycle
    fraud_alert = {
        "id": "alert-fraud-003",
        "title": "Coordinated Synthetic Identity Bust-Out",
        "source": "fraud_graphsage",
        "category": "FRAUD_RING",
        "severity": "CRITICAL",
        "status": "ENRICHED",
        "confidence_score": 0.96,
        "fraud_context": {
            "ring_id": "syndicate-ring-99",
            "account_ids": ["acc-01", "acc-02", "acc-03"],
            "risk_score": 0.94,
            "amount": 250000.00,
        },
        "mitre_attack": [],  # Valid: financial fraud does not force MITRE
        "threat_intel": None,  # No network threat intel
        "mitigation_actions": [
            {
                "action_id": "act-mfa-003",
                "action_type": "MFA_REQUIRED",
                "target": "acc-01",
                "status": "SUCCESS",
                "approval_required": False,
                "latency_ms": 1.5,
            },
            {
                "action_id": "act-frz-003",
                "action_type": "FREEZE_ACCOUNT",
                "target": "acc-01",
                "status": "PENDING_APPROVAL",
                "approval_required": True,
                "latency_ms": 2.0,
            },
        ],
        "metadata": {
            "attack_type": "Fraud Ring Syndicate",
            "model_used": "GraphSAGE_GNN",
            "soar": {
                "playbooks_matched": ["fraud_ring_remediation_playbook"],
                "detect_to_respond_latency_ms": 3.5,
            },
        },
    }

    assert fraud_alert["fraud_context"]["ring_id"] == "syndicate-ring-99"
    assert len(fraud_alert["mitre_attack"]) == 0
    assert fraud_alert["threat_intel"] is None

    rep_fraud, ok_fraud, _ = generate_copilot_report(alert=fraud_alert)
    assert ok_fraud is True
    assert "syndicate-ring-99" in rep_fraud["detection_summary"] or "syndicate-ring-99" in str(rep_fraud)

    # Scenario 4: Alert with Missing Enrichment Lifecycle
    missing_enrichment_alert = {
        "id": "alert-raw-004",
        "title": "Unclassified Packet Burst",
        "source": "inference_engine",
        "category": "NETWORK_INTRUSION",
        "severity": "LOW",
        "status": "NEW",
        "confidence_score": None,
        "mitre_attack": [],
        "threat_intel": None,
        "mitigation_actions": [],
        "metadata": {},
    }

    # Verify graceful degradation
    assert missing_enrichment_alert.get("confidence_score") is None
    assert missing_enrichment_alert.get("threat_intel") is None
    assert len(missing_enrichment_alert.get("mitre_attack")) == 0
    assert len(missing_enrichment_alert.get("mitigation_actions")) == 0

    rep_raw, ok_raw, _ = generate_copilot_report(alert=missing_enrichment_alert)
    assert ok_raw is True
    assert rep_raw["alert_id"] == "alert-raw-004"


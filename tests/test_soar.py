"""Comprehensive unit and integration tests for AEGIS SOAR Playbook Engine, Actions, and Approvals."""

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch
import uuid
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.detection.schemas import DetectionResult, DetectionVerdict
from aegis.interfaces.response import BaseResponseAction
from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AlertStatus,
    FraudContext,
    MitigationAction,
    MitreAttackMapping,
    ThreatIntelContext,
)
from aegis.soar.actions import (
    BlockIPAction,
    FreezeAccountAction,
    IsolateHostAction,
    MFARequiredAction,
    NotifyAction,
)
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.engine import SOAREngine
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS, SOARPlaybook, SOARPlaybookCondition, match_playbooks
from aegis.soar.schemas import (
    ActionApprovalRequest,
    ActionStatus,
    ActionType,
    ApprovalMode,
)
from aegis.soar.state import SOARSandboxState
from aegis.streaming.consumer import AegisDetectionConsumer
from aegis.streaming.local_broker import InMemoryStreamingBroker
from aegis.streaming.producer import AegisEventProducer


@pytest.fixture(autouse=True)
def reset_global_sandbox():
    """Ensure global SOAR sandbox is clean before each test."""
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()
    yield
    sandbox.reset()


@pytest.fixture
def temp_sandbox(tmp_path):
    """Fixture providing an isolated temporary SQLite SOAR sandbox state."""
    db_file = tmp_path / "test_soar_sandbox.db"
    sandbox = SOARSandboxState(db_path=str(db_file))
    sandbox.reset()
    return sandbox


@pytest.fixture
def sample_portscan_alert() -> Alert:
    """Fixture returning an enriched PortScan alert."""
    return Alert(
        id=f"alert-test-portscan-{uuid.uuid4().hex[:8]}",
        event_id=f"evt-scan-{uuid.uuid4().hex[:8]}",
        title="Network Intrusion: PortScan Probing Detected",
        description="High volume SYN scan detected from external address.",
        category=AlertCategory.NETWORK_INTRUSION,
        severity=AlertSeverity.HIGH,
        status=AlertStatus.ENRICHED,
        confidence_score=0.95,
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0043",
                tactic_name="Reconnaissance",
                technique_id="T1046",
                technique_name="Network Service Discovery",
                confidence=1.0,
            )
        ],
        threat_intel=ThreatIntelContext(
            source_ip="198.51.100.25",
            destination_ip="10.0.0.15",
            reputation_score=85.0,
            ioc_matches=["Known Scanner IP: 198.51.100.25"],
        ),
        metadata={
            "attack_type": "PortScan",
            "src_ip": "198.51.100.25",
            "dst_ip": "10.0.0.15",
            "enrichment": {"severity_score": 82.0},
        },
    )


@pytest.fixture
def sample_c2_alert() -> Alert:
    """Fixture returning a critical C2 alert requiring analyst approval."""
    return Alert(
        id=f"alert-test-c2-{uuid.uuid4().hex[:8]}",
        event_id=f"evt-c2-{uuid.uuid4().hex[:8]}",
        title="Command and Control: External Beaconing",
        description="Encrypted beaconing to known malicious C2 infrastructure.",
        category=AlertCategory.MALWARE_C2,
        severity=AlertSeverity.CRITICAL,
        status=AlertStatus.ENRICHED,
        confidence_score=0.92,
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0011",
                tactic_name="Command and Control",
                technique_id="T1071",
                technique_name="Application Layer Protocol",
                confidence=1.0,
            )
        ],
        threat_intel=ThreatIntelContext(
            source_ip="203.0.113.88",
            destination_ip="10.0.0.50",
            reputation_score=95.0,
            threat_actors=["APT29"],
        ),
        metadata={
            "attack_type": "C2_Beacon",
            "src_ip": "203.0.113.88",
            "dst_ip": "10.0.0.50",
            "enrichment": {"severity_score": 90.0},
        },
    )


# ==============================================================================
# 1. ACTION CREATION & UNIQUE ACTION IDS
# ==============================================================================

def test_action_creation():
    """Verify MitigationAction schema instantiation and default values."""
    action = MitigationAction(
        action_type=ActionType.BLOCK_IP.value,
        target="198.51.100.5",
        alert_id="alert-123",
        event_id="evt-456",
    )
    assert action.action_id.startswith("act-")
    assert action.status == ActionStatus.PENDING_APPROVAL.value
    assert action.action_type == "BLOCK_IP"
    assert action.target == "198.51.100.5"
    assert action.approval_required is False
    assert action.approved is None
    assert action.requested_at is not None
    assert isinstance(action.details, dict)


def test_unique_action_ids():
    """Verify that multiple generated actions have collision-resistant unique IDs."""
    ids = {
        MitigationAction(
            action_type=ActionType.NOTIFY.value,
            target="soc_team",
        ).action_id
        for _ in range(200)
    }
    assert len(ids) == 200
    for act_id in ids:
        assert act_id.startswith("act-")
        assert len(act_id) > 10


# ==============================================================================
# 2. INDIVIDUAL RESPONSE ACTIONS (BLOCK, ISOLATE, MFA, FREEZE, NOTIFY)
# ==============================================================================

def test_block_ip_action(temp_sandbox, sample_portscan_alert):
    """Test BlockIPAction adds target IP to sandbox blocklist and measures latency."""
    action_handler = BlockIPAction(sandbox=temp_sandbox)
    assert action_handler.can_handle(sample_portscan_alert) is True

    action_result = action_handler.execute(sample_portscan_alert)

    assert action_result.status == ActionStatus.SUCCESS.value
    assert action_result.target == "198.51.100.25"
    assert action_result.action_type == ActionType.BLOCK_IP.value
    assert action_result.latency_ms is not None
    assert action_result.latency_ms >= 0.0
    assert temp_sandbox.is_ip_blocked("198.51.100.25") is True
    assert temp_sandbox.is_ip_blocked("1.1.1.1") is False


def test_isolate_host_action(temp_sandbox, sample_c2_alert):
    """Test IsolateHostAction marks target host as ISOLATED in sandbox store."""
    action_handler = IsolateHostAction(sandbox=temp_sandbox)
    assert action_handler.can_handle(sample_c2_alert) is True

    action_result = action_handler.execute(sample_c2_alert, approved_by="analyst_alice")

    assert action_result.status == ActionStatus.SUCCESS.value
    assert action_result.target == "10.0.0.50"
    assert action_result.action_type == ActionType.ISOLATE_HOST.value
    assert action_result.approved_by == "analyst_alice"
    assert temp_sandbox.is_host_isolated("10.0.0.50") is True
    assert temp_sandbox.is_host_isolated("10.0.0.99") is False


def test_mfa_required_action(temp_sandbox):
    """Test MFARequiredAction flags account for step-up MFA in sandbox."""
    alert = Alert(
        title="Suspicious Login: Brute Force",
        description="Multiple failed authentications",
        fraud_context=FraudContext(account_id="acc-user-777"),
    )
    action_handler = MFARequiredAction(sandbox=temp_sandbox)
    action_result = action_handler.execute(alert)

    assert action_result.status == ActionStatus.SUCCESS.value
    assert action_result.target == "acc-user-777"
    assert action_result.action_type == ActionType.MFA_REQUIRED.value
    assert temp_sandbox.is_mfa_required("acc-user-777") is True
    assert temp_sandbox.is_mfa_required("acc-safe-001") is False


def test_freeze_account_action(temp_sandbox):
    """Test FreezeAccountAction marks account as FROZEN in sandbox."""
    alert = Alert(
        title="Fraud Ring: Synthetic Identity Cluster",
        description="Money mule syndicate detected",
        fraud_context=FraudContext(account_id="acc-fraud-999"),
    )
    action_handler = FreezeAccountAction(sandbox=temp_sandbox)
    action_result = action_handler.execute(alert, approved_by="fraud_specialist_bob")

    assert action_result.status == ActionStatus.SUCCESS.value
    assert action_result.target == "acc-fraud-999"
    assert action_result.action_type == ActionType.FREEZE_ACCOUNT.value
    assert action_result.approved_by == "fraud_specialist_bob"
    assert temp_sandbox.is_account_frozen("acc-fraud-999") is True
    assert temp_sandbox.is_account_frozen("acc-safe-001") is False


def test_notify_action(temp_sandbox, sample_portscan_alert):
    """Test NotifyAction creates a notification event in sandbox store."""
    action_handler = NotifyAction(sandbox=temp_sandbox)
    action_result = action_handler.execute(sample_portscan_alert)

    assert action_result.status == ActionStatus.SUCCESS.value
    assert action_result.action_type == ActionType.NOTIFY.value
    assert "notif-" in action_result.details.get("notification_id", "")

    notifs = temp_sandbox.get_notifications(limit=10)
    assert len(notifs) >= 1
    assert "PortScan Probing Detected" in notifs[0]["message"]


# ==============================================================================
# 3. PLAYBOOK MATCHING, NON-MATCHING & THRESHOLDS
# ==============================================================================

def test_playbook_matching(sample_portscan_alert, sample_c2_alert):
    """Verify deterministic playbook matching on attack type, MITRE technique, and severity."""
    # PortScan match
    portscan_matches = match_playbooks(sample_portscan_alert)
    assert len(portscan_matches) >= 1
    assert portscan_matches[0].name == "block_high_confidence_portscan"
    assert portscan_matches[0].approval == ApprovalMode.AUTO

    # C2 Beacon match
    c2_matches = match_playbooks(sample_c2_alert)
    assert len(c2_matches) >= 1
    assert c2_matches[0].name == "isolate_high_risk_c2"
    assert c2_matches[0].approval == ApprovalMode.ANALYST


def test_playbook_non_matching():
    """Verify alerts not meeting criteria do not match targeted playbooks."""
    low_sev_alert = Alert(
        title="Informational Probe",
        description="Low severity ping sweep",
        confidence_score=0.40,
        metadata={"attack_type": "PingSweep", "enrichment": {"severity_score": 15.0}},
    )
    matches = match_playbooks(low_sev_alert)
    # PingSweep with severity 15 should match 0 playbooks (since notify threshold is 25)
    assert len(matches) == 0


def test_severity_thresholds(sample_portscan_alert):
    """Verify playbooks do not match if severity is below min_severity."""
    # PortScan playbook requires min_severity=70.0
    sample_portscan_alert.metadata["enrichment"]["severity_score"] = 65.0
    matches = match_playbooks(sample_portscan_alert)
    assert not any(p.name == "block_high_confidence_portscan" for p in matches)

    sample_portscan_alert.metadata["enrichment"]["severity_score"] = 75.0
    matches = match_playbooks(sample_portscan_alert)
    assert any(p.name == "block_high_confidence_portscan" for p in matches)


def test_confidence_thresholds(sample_portscan_alert):
    """Verify playbooks do not match if confidence is below min_confidence."""
    # PortScan requires min_confidence=0.80
    sample_portscan_alert.confidence_score = 0.70
    matches = match_playbooks(sample_portscan_alert)
    assert not any(p.name == "block_high_confidence_portscan" for p in matches)

    sample_portscan_alert.confidence_score = 0.85
    matches = match_playbooks(sample_portscan_alert)
    assert any(p.name == "block_high_confidence_portscan" for p in matches)


# ==============================================================================
# 4. SOAR ENGINE EXECUTION & HUMAN-IN-THE-LOOP APPROVALS
# ==============================================================================

def test_automatic_approval_execution(temp_sandbox, sample_portscan_alert):
    """Verify auto-approval playbooks execute immediately without human intervention."""
    engine = SOAREngine(sandbox=temp_sandbox)
    updated_alert, actions = engine.evaluate_and_execute(sample_portscan_alert)

    assert len(actions) == 2  # BLOCK_IP + NOTIFY
    assert actions[0].status == ActionStatus.SUCCESS.value
    assert actions[0].approval_required is False
    assert actions[0].action_type == ActionType.BLOCK_IP.value
    assert temp_sandbox.is_ip_blocked("198.51.100.25") is True

    # Check alert metadata attachment
    assert "soar" in updated_alert.metadata
    assert updated_alert.metadata["soar"]["actions_count"] == 2
    assert updated_alert.metadata["soar"]["action_latency_ms"] >= 0.0


def test_pending_analyst_approval_flow(temp_sandbox, sample_c2_alert):
    """Verify analyst-approval playbooks enter PENDING_APPROVAL and do not mutate sandbox immediately."""
    engine = SOAREngine(sandbox=temp_sandbox)
    updated_alert, actions = engine.evaluate_and_execute(sample_c2_alert)

    assert len(actions) == 2  # ISOLATE_HOST (pending) + NOTIFY (pending)
    isolate_act = next(a for a in actions if a.action_type == ActionType.ISOLATE_HOST.value)

    assert isolate_act.status == ActionStatus.PENDING_APPROVAL.value
    assert isolate_act.approval_required is True
    assert isolate_act.approved is None
    assert temp_sandbox.is_host_isolated("10.0.0.50") is False  # Must not be isolated yet

    # Now simulate Analyst Approval
    approved_act = approve_action(
        action_id=isolate_act.action_id,
        approved_by="lead_soc_analyst_dan",
        sandbox=temp_sandbox,
    )

    assert approved_act.status == ActionStatus.SUCCESS.value
    assert approved_act.approved is True
    assert approved_act.approved_by == "lead_soc_analyst_dan"
    assert approved_act.latency_ms is not None
    assert temp_sandbox.is_host_isolated("10.0.0.50") is True  # Host is now isolated


def test_reject_action_flow(temp_sandbox, sample_c2_alert):
    """Verify analyst rejection updates action status to REJECTED and leaves state unchanged."""
    engine = SOAREngine(sandbox=temp_sandbox)
    _, actions = engine.evaluate_and_execute(sample_c2_alert)

    isolate_act = next(a for a in actions if a.action_type == ActionType.ISOLATE_HOST.value)
    assert isolate_act.status == ActionStatus.PENDING_APPROVAL.value

    # Analyst rejects
    rejected_act = reject_action(
        action_id=isolate_act.action_id,
        rejected_by="soc_tier2_sam",
        reason="False positive beacon on internal NTP service",
        sandbox=temp_sandbox,
    )

    assert rejected_act.status == ActionStatus.REJECTED.value
    assert rejected_act.approved is False
    assert rejected_act.approved_by == "soc_tier2_sam"
    assert "False positive" in rejected_act.result
    assert temp_sandbox.is_host_isolated("10.0.0.50") is False


def test_approval_rejection_invalid_states(temp_sandbox):
    """Verify approve/reject on non-existent or already-executed actions raises ValueError."""
    with pytest.raises(ValueError, match="not found"):
        approve_action("act-nonexistent-999", sandbox=temp_sandbox)

    with pytest.raises(ValueError, match="not found"):
        reject_action("act-nonexistent-999", sandbox=temp_sandbox)

    # Save an already successful action
    action = MitigationAction(
        action_id="act-done-1",
        action_type=ActionType.BLOCK_IP.value,
        target="10.0.0.1",
        status=ActionStatus.SUCCESS.value,
    )
    temp_sandbox.save_action(action)

    with pytest.raises(ValueError, match="expected PENDING_APPROVAL"):
        approve_action("act-done-1", sandbox=temp_sandbox)

    with pytest.raises(ValueError, match="expected PENDING_APPROVAL"):
        reject_action("act-done-1", sandbox=temp_sandbox)


# ==============================================================================
# 5. LATENCY, RESILIENCE, IDEMPOTENCY & STATE PERSISTENCE
# ==============================================================================

def test_action_latency_measurement(temp_sandbox, sample_portscan_alert):
    """Verify action execution latency is accurately measured from real timestamps."""
    engine = SOAREngine(sandbox=temp_sandbox)
    updated_alert, actions = engine.evaluate_and_execute(sample_portscan_alert)

    assert len(actions) > 0
    for act in actions:
        if act.status == ActionStatus.SUCCESS.value:
            assert act.latency_ms is not None
            assert act.latency_ms >= 0.0
            assert act.started_at is not None
            assert act.completed_at is not None
            assert act.completed_at >= act.started_at

    soar_meta = updated_alert.metadata.get("soar", {})
    assert "action_latency_ms" in soar_meta
    assert soar_meta["action_latency_ms"] >= 0.0


def test_action_failure_resilience(temp_sandbox, sample_portscan_alert):
    """Verify that a failure in one action does not crash the engine or drop the alert."""
    engine = SOAREngine(sandbox=temp_sandbox)

    # Force a mock error on block_ip
    with patch.object(temp_sandbox, "block_ip", side_effect=RuntimeError("Simulated DB lock error")):
        updated_alert, actions = engine.evaluate_and_execute(sample_portscan_alert)

    assert updated_alert is not None
    assert updated_alert.id == sample_portscan_alert.id
    # Alert is preserved even if error occurred
    assert "soar_error" in updated_alert.metadata or "soar" in updated_alert.metadata


def test_idempotency_duplicate_prevention(temp_sandbox, sample_portscan_alert):
    """Verify that re-evaluating the same alert twice does not duplicate actions or executions."""
    engine = SOAREngine(sandbox=temp_sandbox)

    # First evaluation
    alert_1, actions_1 = engine.evaluate_and_execute(sample_portscan_alert)
    assert len(actions_1) == 2

    # Second evaluation on same alert
    alert_2, actions_2 = engine.evaluate_and_execute(alert_1)
    # Duplicate actions should be skipped
    assert len(actions_2) == 0

    # Total actions in state store should still only be 2
    all_actions = temp_sandbox.get_actions()
    assert len(all_actions) == 2


def test_state_persistence_and_reset(temp_sandbox):
    """Verify sandbox data persists across re-connections and clears on reset."""
    temp_sandbox.block_ip("192.0.2.1", alert_id="alert-1", reason="Malicious")
    temp_sandbox.isolate_host("srv-db-01", alert_id="alert-1", reason="Compromised")
    temp_sandbox.set_mfa_required("user-admin", alert_id="alert-1")
    temp_sandbox.freeze_account("acc-999", alert_id="alert-1", reason="Fraud")
    temp_sandbox.record_notification("slack", "Test msg", alert_id="alert-1")

    # Reconnect using new instance pointing to same db
    sandbox2 = SOARSandboxState(db_path=temp_sandbox.db_path)
    assert sandbox2.is_ip_blocked("192.0.2.1") is True
    assert sandbox2.is_host_isolated("srv-db-01") is True
    assert sandbox2.is_mfa_required("user-admin") is True
    assert sandbox2.is_account_frozen("acc-999") is True
    assert len(sandbox2.get_notifications()) == 1

    # Reset
    sandbox2.reset()
    assert sandbox2.is_ip_blocked("192.0.2.1") is False
    assert sandbox2.is_host_isolated("srv-db-01") is False
    assert sandbox2.is_mfa_required("user-admin") is False
    assert sandbox2.is_account_frozen("acc-999") is False
    assert len(sandbox2.get_notifications()) == 0


def test_alert_mitigation_actions_preservation(temp_sandbox, sample_portscan_alert):
    """Verify existing mitigation actions in an alert are preserved when new actions are added."""
    initial_action = MitigationAction(
        action_id="act-initial-manual-01",
        alert_id=sample_portscan_alert.id,
        action_type="CUSTOM_NOTE",
        target="soc_analyst",
        status=ActionStatus.SUCCESS.value,
    )
    sample_portscan_alert.mitigation_actions.append(initial_action)

    engine = SOAREngine(sandbox=temp_sandbox)
    updated_alert, _ = engine.evaluate_and_execute(sample_portscan_alert)

    action_ids = [a.action_id for a in updated_alert.mitigation_actions]
    assert "act-initial-manual-01" in action_ids
    assert len(updated_alert.mitigation_actions) == 3


# ==============================================================================
# 6. FASTAPI SOAR ROUTES & APPROVAL API TESTS
# ==============================================================================

def test_soar_api_status(client: TestClient):
    """Test GET /api/v1/soar/status endpoint returns playbook configuration and sandbox counts."""
    response = client.get("/api/v1/soar/status")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "operational"
    assert data["playbooks_count"] >= 5
    assert "sandbox_metrics" in data
    assert data["mode"] == "sandbox_simulated"


def test_soar_api_evaluate(client: TestClient, sample_portscan_alert):
    """Test POST /api/v1/soar/evaluate endpoint executes playbooks and returns updated alert."""
    payload = sample_portscan_alert.model_dump(mode="json")
    response = client.post("/api/v1/soar/evaluate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == sample_portscan_alert.id
    assert len(data["mitigation_actions"]) >= 1
    assert "soar" in data["metadata"]


def test_soar_api_actions_approve_reject(client: TestClient, sample_c2_alert):
    """Test POST /api/v1/soar/actions/{id}/approve and reject via FastAPI."""
    # 1. Trigger evaluation to generate pending action
    payload = sample_c2_alert.model_dump(mode="json")
    eval_resp = client.post("/api/v1/soar/evaluate", json=payload)
    assert eval_resp.status_code == 200
    alert_data = eval_resp.json()

    # Find the ISOLATE_HOST action
    isolate_actions = [
        a for a in alert_data["mitigation_actions"]
        if a["action_type"] == ActionType.ISOLATE_HOST.value and a["status"] == ActionStatus.PENDING_APPROVAL.value
    ]
    assert len(isolate_actions) >= 1
    target_action_id = isolate_actions[0]["action_id"]

    # 2. Query actions endpoint
    actions_resp = client.get(f"/api/v1/soar/actions?status={ActionStatus.PENDING_APPROVAL.value}")
    assert actions_resp.status_code == 200
    action_ids = [a["action_id"] for a in actions_resp.json()]
    assert target_action_id in action_ids

    # 3. Approve action via API
    approve_resp = client.post(
        f"/api/v1/soar/actions/{target_action_id}/approve",
        json={"approved_by": "api_analyst_charlie", "reason": "Verified threat beacon"},
    )
    assert approve_resp.status_code == 200
    approved_data = approve_resp.json()
    assert approved_data["status"] == ActionStatus.SUCCESS.value
    assert approved_data["approved"] is True
    assert approved_data["approved_by"] == "api_analyst_charlie"

    # 4. Check blocklist / isolated hosts endpoints
    hosts_resp = client.get("/api/v1/soar/isolated-hosts")
    assert hosts_resp.status_code == 200
    assert any(h["host"] == approved_data["target"] for h in hosts_resp.json())


def test_soar_api_blocklist_and_hosts(client: TestClient):
    """Test GET /api/v1/soar/blocklist and /isolated-hosts endpoints."""
    resp_block = client.get("/api/v1/soar/blocklist")
    assert resp_block.status_code == 200
    assert isinstance(resp_block.json(), list)

    resp_hosts = client.get("/api/v1/soar/isolated-hosts")
    assert resp_hosts.status_code == 200
    assert isinstance(resp_hosts.json(), list)


# ==============================================================================
# 7. STREAMING INTEGRATION TEST (Detection -> Enrichment -> SOAR)
# ==============================================================================

def test_streaming_detection_enrichment_soar_pipeline():
    """Verify streaming consumer runs full Detection -> Threat Intel -> SOAR Playbooks pipeline."""
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()
    broker = InMemoryStreamingBroker.get_instance()
    broker.clear()

    consumer = AegisDetectionConsumer(backend="local")
    producer = AegisEventProducer(backend="local")


    # High-confidence PortScan flow event
    flow_features = {
        "Destination Port": 24444,
        "Flow Duration": 23,
        "Total Fwd Packets": 1,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 0,
        "Total Length of Bwd Packets": 6,
        "Fwd Packet Length Max": 0,
        "Fwd Packet Length Min": 0,
        "Fwd Packet Length Mean": 0.0,
        "Bwd Packet Length Max": 6,
        "Bwd Packet Length Min": 6,
        "Bwd Packet Length Mean": 6.0,
        "Flow Bytes/s": 260869.5,
        "Flow Packets/s": 86956.5,
        "Flow IAT Mean": 23.0,
        "Flow IAT Std": 0.0,
        "Flow IAT Max": 23.0,
        "Flow IAT Min": 23.0,
        "FIN Flag Count": 0,
        "SYN Flag Count": 0,
        "RST Flag Count": 0,
        "Packet Length Mean": 2.0,
        "Average Packet Size": 3.0,
    }

    # Publish flow event
    sent_event = producer.send_event(
        features=flow_features,
        metadata={"src_ip": "198.51.100.77", "dst_ip": "10.0.0.88"},
        source="test_stream",
    )

    # Process via consumer
    results = consumer.poll_messages(max_records=1, timeout_sec=2.0)
    assert len(results) == 1
    det_res, alert = results[0]

    assert det_res is not None
    assert alert is not None
    assert alert.event_id == sent_event.event_id

    # Verify SOAR actions attached
    assert len(alert.mitigation_actions) >= 1
    assert "soar" in alert.metadata
    assert alert.metadata["soar"]["actions_count"] >= 1
    assert "action_latency_ms" in alert.metadata["soar"]

    # If pending approval action generated, approve it and verify state
    pending = [a for a in alert.mitigation_actions if a.status == ActionStatus.PENDING_APPROVAL.value]
    if pending:
        act = pending[0]
        approved = approve_action(act.action_id, approved_by="stream_analyst")
        assert approved.status == ActionStatus.SUCCESS.value
    else:
        # Auto-mitigated
        assert sandbox.is_ip_blocked("198.51.100.77") is True

    consumer.close()

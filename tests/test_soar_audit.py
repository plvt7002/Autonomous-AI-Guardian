"""Rigorous Audit and Invariant Verification Test Suite for Phase 5.5 SOAR Policy, Safety & Integration."""

from datetime import datetime, timezone
from unittest.mock import patch
import uuid
import pytest
from fastapi.testclient import TestClient

from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AlertStatus,
    MitigationAction,
    MitreAttackMapping,
    ThreatIntelContext,
)
from aegis.soar.actions import (
    BlockIPAction,
    DisableUserAction,
    IsolateHostAction,
    MFARequiredAction,
    NotifyAction,
)
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.engine import SOAREngine
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS, SOARPlaybook, SOARPlaybookCondition, match_playbooks
from aegis.soar.schemas import ActionStatus, ActionType, ApprovalMode
from aegis.soar.state import SOARSandboxState
from backend.core.soar_bridge import ATTACK_CHAIN_PLAYBOOKS


@pytest.fixture(autouse=True)
def clean_sandbox():
    """Ensure sandbox state is isolated and reset for each audit test."""
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()
    yield
    sandbox.reset()


# ==============================================================================
# 1. PLAYBOOK POLICY AUDIT TESTS
# ==============================================================================

def test_audit_playbook_policy_classification():
    """Audit every built-in playbook to verify intentional classification of AUTO vs ANALYST actions."""
    for pb in ATTACK_CHAIN_PLAYBOOKS:
        # High-impact actions must require ANALYST approval
        if ActionType.ISOLATE_HOST in pb.actions or ActionType.DISABLE_USER in pb.actions:
            assert pb.approval == ApprovalMode.ANALYST, (
                f"Playbook '{pb.name}' contains high-impact action ({pb.actions}) but approval is '{pb.approval}'. "
                "High-impact containment must require ANALYST approval."
            )
        else:
            # Low-impact actions (BLOCK_IP, NOTIFY, MFA_REQUIRED) can be AUTO
            assert pb.approval == ApprovalMode.AUTO, (
                f"Playbook '{pb.name}' contains only low-impact actions ({pb.actions}) but approval is '{pb.approval}'."
            )


# ==============================================================================
# 2. HUMAN-IN-THE-LOOP AUDIT TESTS
# ==============================================================================

def test_audit_human_in_the_loop_isolation_and_user_disable():
    """Verify ISOLATE_HOST and DISABLE_USER require approval, remain pending, and execute once when approved."""
    sandbox = SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=sandbox, playbooks=ATTACK_CHAIN_PLAYBOOKS)

    # 1. Test Host Isolation Gate
    c2_alert = Alert(
        id=f"audit-c2-{uuid.uuid4().hex[:8]}",
        title="Malware C2 Beaconing",
        description="Beaconing to C2 server",
        category=AlertCategory.MALWARE_C2,
        severity=AlertSeverity.CRITICAL,
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0011",
                tactic_name="Command and Control",
                technique_id="T1071",
                technique_name="Application Layer Protocol",
            )
        ],
        metadata={"dst_ip": "10.0.0.99", "enrichment": {"severity_score": 88.0}},
    )

    _, actions_c2 = engine.evaluate_and_execute(c2_alert)
    isolate_act = next(a for a in actions_c2 if a.action_type == ActionType.ISOLATE_HOST.value)

    assert isolate_act.status == ActionStatus.PENDING_APPROVAL.value
    assert isolate_act.approval_required is True
    assert sandbox.is_host_isolated("10.0.0.99") is False

    # Approve
    approved_iso = approve_action(isolate_act.action_id, approved_by="senior_analyst_bob")
    assert approved_iso.status == ActionStatus.SUCCESS.value
    assert approved_iso.approved is True
    assert approved_iso.approved_by == "senior_analyst_bob"
    assert sandbox.is_host_isolated("10.0.0.99") is True

    # 2. Test User Disable Gate
    user_alert = Alert(
        id=f"audit-user-{uuid.uuid4().hex[:8]}",
        title="Compromised Account Detected",
        description="Suspicious privilege escalation activity",
        category=AlertCategory.ANOMALOUS_ACCESS,
        severity=AlertSeverity.CRITICAL,
        metadata={"user_id": "svc_sql_001", "enrichment": {"severity_score": 85.0}},
    )

    _, actions_user = engine.evaluate_and_execute(user_alert)
    disable_act = next(a for a in actions_user if a.action_type == ActionType.DISABLE_USER.value)

    assert disable_act.status == ActionStatus.PENDING_APPROVAL.value
    assert disable_act.approval_required is True
    assert sandbox.is_user_disabled("svc_sql_001") is False

    # Approve
    approved_dis = approve_action(disable_act.action_id, approved_by="soc_lead_carol")
    assert approved_dis.status == ActionStatus.SUCCESS.value
    assert approved_dis.approved is True
    assert approved_dis.approved_by == "soc_lead_carol"
    assert sandbox.is_user_disabled("svc_sql_001") is True


def test_audit_rejected_actions_never_execute():
    """Verify rejected actions never execute changes in the sandbox store."""
    sandbox = SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=sandbox)

    alert = Alert(
        id=f"audit-c2-rej-{uuid.uuid4().hex[:8]}",
        title="Malware C2 Outbound",
        description="Beaconing probe",
        category=AlertCategory.MALWARE_C2,
        severity=AlertSeverity.CRITICAL,
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0011",
                tactic_name="Command and Control",
                technique_id="T1071",
                technique_name="Application Layer Protocol",
            )
        ],
        metadata={"dst_ip": "10.0.0.77", "enrichment": {"severity_score": 85.0}},
    )

    _, actions = engine.evaluate_and_execute(alert)
    isolate_act = next(a for a in actions if a.action_type == ActionType.ISOLATE_HOST.value)

    # Reject
    rejected_act = reject_action(
        isolate_act.action_id,
        rejected_by="soc_tier1_dave",
        reason="Approved internal vulnerability scan",
    )
    assert rejected_act.status == ActionStatus.REJECTED.value
    assert rejected_act.approved is False
    assert rejected_act.approved_by == "soc_tier1_dave"
    assert sandbox.is_host_isolated("10.0.0.77") is False


# ==============================================================================
# 3. IDEMPOTENCY AUDIT TESTS
# ==============================================================================

def test_audit_idempotency_single_playbook_replay():
    """Verify re-evaluating identical alert produces 0 duplicate actions."""
    sandbox = SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=sandbox)

    alert = Alert(
        id=f"audit-scan-idemp-{uuid.uuid4().hex[:8]}",
        title="Network Intrusion: PortScan",
        description="PortScan probe",
        category=AlertCategory.NETWORK_INTRUSION,
        severity=AlertSeverity.HIGH,
        confidence_score=0.95,
        metadata={"attack_type": "PortScan", "src_ip": "198.51.100.99", "enrichment": {"severity_score": 80.0}},
    )

    _, actions_1 = engine.evaluate_and_execute(alert)
    assert len(actions_1) == 2

    # Second evaluation on same alert
    _, actions_2 = engine.evaluate_and_execute(alert)
    assert len(actions_2) == 0

    # Total in DB should still be 2
    assert len(sandbox.get_actions()) == 2


def test_audit_multiple_matching_playbooks_execute_each_once():
    """Verify an alert matching multiple distinct playbooks executes each intended action once without cross-playbook duplication."""
    sandbox = SOARSandboxState.get_instance()

    custom_playbooks = [
        SOARPlaybook(
            id="pb-custom-1",
            name="custom_portscan_block",
            description="Block IP on PortScan",
            condition=SOARPlaybookCondition(attack_type="portscan"),
            actions=[ActionType.BLOCK_IP],
            approval=ApprovalMode.AUTO,
        ),
        SOARPlaybook(
            id="pb-custom-2",
            name="custom_portscan_mfa",
            description="Challenge MFA on PortScan",
            condition=SOARPlaybookCondition(attack_type="portscan"),
            actions=[ActionType.BLOCK_IP, ActionType.MFA_REQUIRED],  # Has overlapping BLOCK_IP and new MFA_REQUIRED
            approval=ApprovalMode.AUTO,
        ),
    ]

    engine = SOAREngine(sandbox=sandbox, playbooks=custom_playbooks)

    alert = Alert(
        id=f"audit-multi-pb-{uuid.uuid4().hex[:8]}",
        title="PortScan Inbound",
        description="Port scan probe",
        metadata={"attack_type": "PortScan", "src_ip": "198.51.100.123", "account_id": "acc-user-456"},
    )

    _, actions = engine.evaluate_and_execute(alert)

    # BLOCK_IP should execute once (from pb-custom-1), and MFA_REQUIRED once (from pb-custom-2); duplicate BLOCK_IP in pb-custom-2 is skipped!
    action_types = [a.action_type for a in actions]
    assert action_types.count(ActionType.BLOCK_IP.value) == 1
    assert action_types.count(ActionType.MFA_REQUIRED.value) == 1
    assert len(actions) == 2


# ==============================================================================
# 4. FAILURE RESILIENCE AUDIT TESTS
# ==============================================================================

def test_audit_missing_targets_safe_fallback():
    """Verify alert with missing IP, host, and account resolves safely without throwing exceptions."""
    sandbox = SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=sandbox)

    # Completely blank metadata and raw_event
    alert = Alert(
        id=f"audit-empty-meta-{uuid.uuid4().hex[:8]}",
        title="PortScan",
        description="Port scan with no IP metadata",
        category=AlertCategory.NETWORK_INTRUSION,
        severity=AlertSeverity.HIGH,
        metadata={"attack_type": "PortScan", "enrichment": {"severity_score": 75.0}},
    )

    # Should execute without throwing
    updated_alert, actions = engine.evaluate_and_execute(alert)
    assert updated_alert is not None
    assert isinstance(actions, list)


def test_audit_action_exception_resilience():
    """Verify that an unexpected exception in an action handler does not crash the pipeline."""
    sandbox = SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=sandbox)

    alert = Alert(
        id=f"audit-crash-test-{uuid.uuid4().hex[:8]}",
        title="PortScan Inbound",
        description="Probe",
        metadata={"attack_type": "PortScan", "src_ip": "198.51.100.200", "enrichment": {"severity_score": 80.0}},
    )

    with patch.object(sandbox, "block_ip", side_effect=Exception("Simulated SQLite Disk Error")):
        updated_alert, _ = engine.evaluate_and_execute(alert)

    # Pipeline returns alert gracefully
    assert updated_alert is not None
    assert updated_alert.id == alert.id


# ==============================================================================
# 5. LATENCY SEMANTICS & ALERT INTEGRITY
# ==============================================================================

def test_audit_latency_semantics_and_alert_integrity():
    """Verify latency values and preservation of alert attributes."""
    sandbox = SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=sandbox)

    t_ingest = datetime.now(timezone.utc)
    alert = Alert(
        id=f"audit-latency-{uuid.uuid4().hex[:8]}",
        event_id="evt-source-999",
        title="Network Intrusion: PortScan",
        description="PortScan test",
        category=AlertCategory.NETWORK_INTRUSION,
        severity=AlertSeverity.HIGH,
        confidence_score=0.95,
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0043",
                tactic_name="Reconnaissance",
                technique_id="T1046",
                technique_name="Network Service Discovery",
            )
        ],
        threat_intel=ThreatIntelContext(
            source_ip="198.51.100.55",
            destination_ip="10.0.0.10",
            reputation_score=90.0,
        ),
        metadata={
            "attack_type": "PortScan",
            "src_ip": "198.51.100.55",
            "dst_ip": "10.0.0.10",
            "enrichment": {"severity_score": 80.0, "enrichment_latency_ms": 1.25},
            "streaming": {
                "t_ingest": t_ingest.isoformat(),
                "t_detect": t_ingest.isoformat(),
                "detection_latency_ms": 10.5,
                "enrichment_latency_ms": 1.25,
            },
        },
    )

    updated_alert, actions = engine.evaluate_and_execute(alert)

    # Verify Alert Integrity
    assert updated_alert.id == alert.id
    assert updated_alert.event_id == "evt-source-999"
    assert updated_alert.mitre_attack[0].technique_id == "T1046"
    assert updated_alert.threat_intel.source_ip == "198.51.100.55"

    # Verify Latency Values
    soar_meta = updated_alert.metadata.get("soar", {})
    assert "action_latency_ms" in soar_meta
    assert soar_meta["action_latency_ms"] >= 0.0

    streaming_meta = updated_alert.metadata.get("streaming", {})
    assert "total_detect_to_respond_latency_ms" in streaming_meta
    assert streaming_meta["total_detect_to_respond_latency_ms"] >= 0.0


# ==============================================================================
# 6. API AUDIT & ERROR HANDLING
# ==============================================================================

def test_audit_api_endpoints_and_error_handling(client: TestClient):
    """Audit retained SOAR REST API endpoints for correct responses and error statuses."""
    # 1. GET /api/v1/soar/status
    res_status = client.get("/api/v1/soar/status")
    assert res_status.status_code == 200
    assert res_status.json()["status"] == "operational"

    # 2. POST /api/v1/soar/evaluate
    alert_payload = Alert(
        id=f"audit-api-eval-{uuid.uuid4().hex[:8]}",
        title="Network Intrusion: PortScan",
        description="PortScan test",
        metadata={"attack_type": "PortScan", "src_ip": "198.51.100.88", "enrichment": {"severity_score": 80.0}},
    ).model_dump(mode="json")

    res_eval = client.post("/api/v1/soar/evaluate", json=alert_payload)
    assert res_eval.status_code == 200
    assert len(res_eval.json()["mitigation_actions"]) >= 1

    # 3. GET /api/v1/soar/actions
    res_actions = client.get("/api/v1/soar/actions")
    assert res_actions.status_code == 200
    assert isinstance(res_actions.json(), list)

    # 4. Error Handling: Approve non-existent action ID -> 400 Bad Request
    res_err_app = client.post("/api/v1/soar/actions/act-nonexistent-999/approve", json={"approved_by": "analyst"})
    assert res_err_app.status_code == 400
    assert "not found" in res_err_app.json()["detail"].lower()

    # 5. Error Handling: Reject non-existent action ID -> 400 Bad Request
    res_err_rej = client.post("/api/v1/soar/actions/act-nonexistent-999/reject", json={"approved_by": "analyst"})
    assert res_err_rej.status_code == 400
    assert "not found" in res_err_rej.json()["detail"].lower()

    # 6. Sandbox recorded blocked IP
    assert SOARSandboxState.get_instance().is_ip_blocked("198.51.100.88") is True

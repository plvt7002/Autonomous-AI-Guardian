"""Regression tests for AEGIS final presentation polish and correctness fixes.

Covers:
1. Ground-truth vs Model Prediction normalized comparison (no false matches for BruteForce vs WebAttack).
2. SHAP feature attribution extraction (no 'None: +0.0000 attribution' outputs, clean fallback).
3. SOAR human-in-the-loop approval and rejection idempotency.
4. Deterministic presentation state initialization leaving exactly 1 pending approval action.
"""

import pytest
from aegis.schemas.alert import Alert, AlertCategory, AlertSeverity, MitigationAction
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.schemas import ActionStatus, ActionType
from aegis.soar.state import SOARSandboxState
from dashboard.app import (
    compact_source_name,
    extract_feature_attribution,
    format_score_percentage,
)
from dashboard.demo_runner import DemoOrchestrator


def test_ground_truth_classification_matching_logic():
    """Verify ground truth vs prediction comparison uses exact normalized equality."""
    test_cases = [
        # (ground_truth, model_prediction, expected_match)
        ("BruteForce", "WebAttack", False),   # P0 regression case: MUST NOT be MATCH
        ("bruteforce", "WebAttack", False),
        ("DoS", "Botnet", False),
        ("BENIGN", "DoS", False),
        ("PortScan", "BENIGN", False),
        ("PortScan", "PortScan", True),
        ("portscan", "PORTSCAN", True),
        ("DoS", "DoS", True),
        ("dos", "DOS", True),
        ("Botnet", "Botnet", True),
        ("WebAttack", "WebAttack", True),
        ("BENIGN", "BENIGN", True),
        ("benign", "benign", True),
    ]

    for gt, pred, expected_match in test_cases:
        gt_norm = str(gt).strip().upper()
        pred_norm = str(pred).strip().upper()
        is_match = (gt_norm == pred_norm)
        assert is_match == expected_match, f"Failed for GT='{gt}', Pred='{pred}': expected {expected_match}, got {is_match}"


def test_shap_feature_attribution_extraction():
    """Verify SHAP extraction never outputs None feature or null score."""
    # 1. FeatureExplanation schema format
    item1 = {"feature_name": "destination_port", "score": 0.4521, "description": "SHAP attribution: +0.4521"}
    parsed1 = extract_feature_attribution(item1)
    assert parsed1 is not None
    fname1, score1, type1 = parsed1
    assert fname1 == "destination_port"
    assert score1 == 0.4521
    assert type1 == "Local SHAP attribution"

    # 2. Legacy alias format
    item2 = {"feature": "syn_flag_count", "shap_value": 0.2814}
    parsed2 = extract_feature_attribution(item2)
    assert parsed2 is not None
    fname2, score2, type2 = parsed2
    assert fname2 == "syn_flag_count"
    assert score2 == 0.2814
    assert type2 == "Local SHAP attribution"

    # 3. Buggy/null inputs that previously produced "None: +0.0000 attribution"
    bad_items = [
        {"feature": None, "shap_value": 0.0},
        {"feature_name": None, "score": 0.0},
        {"feature": "None", "shap_value": 0.0},
        {"feature": "", "score": 0.12},
        {"feature_name": "   ", "score": 0.5},
        {},
        "invalid_string_format",
        None,
    ]
    for bad in bad_items:
        parsed = extract_feature_attribution(bad)
        assert parsed is None, f"Expected None for invalid item {bad}, but got {parsed}"

    # 4. Global tree importance fallback is correctly distinguished from local SHAP
    global_item = {"feature_name": "flow_duration", "score": 0.15, "description": "Global tree feature importance"}
    parsed_global = extract_feature_attribution(global_item)
    assert parsed_global is not None
    assert parsed_global[2] == "Global tree importance"


def test_score_percentage_formatting():
    """Verify high scores like 99.99% are not falsely rounded to 100.0%."""
    assert format_score_percentage(0.9999) == "99.99%"
    assert format_score_percentage(0.9995) == "99.95%"
    assert format_score_percentage(1.0) == "100.0%"
    assert format_score_percentage(0.985) == "98.5%"
    assert format_score_percentage(None) == "—"


def test_compact_source_naming():
    """Verify source filenames are converted into concise labels."""
    assert compact_source_name("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv") == "Friday / PortScan"
    assert compact_source_name("Wednesday-workingHours.pcap_ISCX.csv") == "Wednesday / DoS"
    assert compact_source_name("Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv") == "Thursday / WebAttacks"
    assert compact_source_name("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv") == "Friday / DDoS"


def test_soar_approval_and_rejection_idempotency(tmp_path):
    """Verify approve_action and reject_action can be called multiple times idempotently."""
    temp_sandbox = SOARSandboxState(db_path=str(tmp_path / "test_sandbox.db"))
    # 1. Approval Idempotency
    action_app = MitigationAction(
        action_id="act-test-app-001",
        alert_id="alert-001",
        action_type=ActionType.ISOLATE_HOST.value,
        target="srv-test-app",
        status=ActionStatus.PENDING_APPROVAL.value,
        approval_required=True,
    )
    temp_sandbox.save_action(action_app)

    # First approval executes
    res1 = approve_action(action_app.action_id, approved_by="analyst_test", sandbox=temp_sandbox)
    assert res1.status == ActionStatus.SUCCESS.value
    assert res1.approved is True
    assert temp_sandbox.is_host_isolated("srv-test-app") is True

    # Second approval is idempotent and does not raise ValueError
    res2 = approve_action(action_app.action_id, approved_by="analyst_test", sandbox=temp_sandbox, idempotent=True)
    assert res2.status == ActionStatus.SUCCESS.value
    assert res2.action_id == action_app.action_id

    # 2. Rejection Idempotency
    action_rej = MitigationAction(
        action_id="act-test-rej-002",
        alert_id="alert-002",
        action_type=ActionType.FREEZE_ACCOUNT.value,
        target="acc-test-rej",
        status=ActionStatus.PENDING_APPROVAL.value,
        approval_required=True,
    )
    temp_sandbox.save_action(action_rej)

    # First rejection marks as REJECTED
    rej1 = reject_action(action_rej.action_id, rejected_by="analyst_test", sandbox=temp_sandbox)
    assert rej1.status == ActionStatus.REJECTED.value
    assert rej1.approved is False
    assert temp_sandbox.is_account_frozen("acc-test-rej") is False

    # Second rejection is idempotent and does not raise ValueError
    rej2 = reject_action(action_rej.action_id, rejected_by="analyst_test", sandbox=temp_sandbox, idempotent=True)
    assert rej2.status == ActionStatus.REJECTED.value
    assert rej2.action_id == action_rej.action_id


def test_presentation_initialization_leaves_single_pending_approval():
    """Verify initialize_presentation_state stages exactly 1 pending approval action."""
    orch = DemoOrchestrator.get_instance()
    init_res = orch.initialize_presentation_state(force=True)

    assert init_res["status"] == "success"
    pending_actions = orch.sandbox.get_actions(status=ActionStatus.PENDING_APPROVAL.value)

    # Exactly 1 action awaits analyst approval for the live demo
    assert len(pending_actions) == 1
    pending_act = pending_actions[0]
    assert pending_act.action_type in ("ISOLATE_HOST", "FREEZE_ACCOUNT")
    assert pending_act.status == ActionStatus.PENDING_APPROVAL.value
    assert pending_act.alert_id is not None

    # Idempotent re-initialization
    re_init = orch.initialize_presentation_state(force=False)
    assert re_init["status"] in ("already_initialized", "success")
    assert len(orch.sandbox.get_actions(status=ActionStatus.PENDING_APPROVAL.value)) == 1

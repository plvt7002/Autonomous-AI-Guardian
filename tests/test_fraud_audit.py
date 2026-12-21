"""Phase 6.5 Technical Audit: Verification of GNN & Graph Fraud Analytics Integrity.

Audits:
  1. Feature & Label Leakage Invariants
  2. Topology Invariance vs Name Independence
  3. Ring Discovery Structural Purity (Positive & Negative Controls)
  4. Evidence-Based Mathematical Risk Scoring
  5. SOAR Safety Policy & Approval Gating
  6. API Error Resilience & Boundary Condition Handling
"""

import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.fraud.detector import GraphBaselineDetector, GraphSAGEDetector, UnifiedFraudDetector
from aegis.fraud.features import extract_account_features, extract_node_feature_vector, FEATURE_NAMES
from aegis.fraud.graph import EntityGraph
from aegis.fraud.model import PYG_AVAILABLE, GraphSAGENet, build_pyg_data
from aegis.fraud.rings import discover_fraud_rings, _calculate_ring_risk
from aegis.fraud.schemas import Transaction, FraudRiskLevel, EntityType
from aegis.fraud.service import FraudService
from aegis.schemas.alert import AlertCategory, AlertSeverity
from aegis.soar.approval import approve_action
from aegis.soar.state import SOARSandboxState
from scripts.generate_fraud_demo_data import generate_fraud_dataset


@pytest.fixture(autouse=True)
def clean_audit_state():
    """Ensure clean sandbox and fraud service state for every audit test."""
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()
    service = FraudService.get_instance()
    service.reset()
    yield
    sandbox.reset()
    service.reset()


# ==============================================================================
# 1. GRAPH FEATURE LEAKAGE AUDIT
# ==============================================================================

def test_feature_extraction_no_label_leakage():
    """Verify that is_fraud, target names, or test labels are NEVER present in extracted features."""
    g = EntityGraph()
    tx = Transaction(
        account_id="acc-target-test",
        device_id="dev-101",
        ip_address="198.51.100.1",
        card_id="card-001",
        merchant_id="merch-99",
        amount=500.0,
        is_fraud=True,
        metadata={"ring_id": "ring-fake-999"},
    )
    g.add_transaction(tx)

    feat = extract_account_features("acc-target-test", g)
    assert set(feat.keys()) == set(FEATURE_NAMES)
    for forbidden in ["is_fraud", "fraud", "label", "ring_id", "target"]:
        assert forbidden not in feat

    vec = extract_node_feature_vector("acc:acc-target-test", g)
    assert len(vec) == 10
    assert not any(val is None for val in vec)


def test_topology_feature_invariance_to_account_naming():
    """Verify that account IDs (e.g. 'acc-syndicate-001' vs 'acc-alice-999') produce identical feature vectors."""
    # Graph A: account named 'acc-syndicate-001'
    g_a = EntityGraph()
    g_a.add_transaction(Transaction(account_id="acc-syndicate-001", device_id="dev-shared", ip_address="1.1.1.1", amount=250.0))
    g_a.add_transaction(Transaction(account_id="acc-syndicate-002", device_id="dev-shared", ip_address="1.1.1.1", amount=250.0))

    # Graph B: account named 'acc-innocent-user'
    g_b = EntityGraph()
    g_b.add_transaction(Transaction(account_id="acc-innocent-user", device_id="dev-shared", ip_address="1.1.1.1", amount=250.0))
    g_b.add_transaction(Transaction(account_id="acc-other-user", device_id="dev-shared", ip_address="1.1.1.1", amount=250.0))

    feat_a = extract_account_features("acc-syndicate-001", g_a)
    feat_b = extract_account_features("acc-innocent-user", g_b)

    assert feat_a == feat_b

    # Verify baseline detector produces identical risk scores
    baseline = GraphBaselineDetector()
    scores_a, _ = baseline.score_accounts(g_a)
    scores_b, _ = baseline.score_accounts(g_b)
    assert scores_a["acc-syndicate-001"] == scores_b["acc-innocent-user"]


# ==============================================================================
# 2. RING DISCOVERY PURITY (POSITIVE & NEGATIVE CONTROLS)
# ==============================================================================

def test_ring_discovery_negative_control_naming_does_not_trigger():
    """Negative Control: Disjoint accounts with suspicious names must NOT be flagged as a fraud ring."""
    g = EntityGraph()
    # 4 accounts with 'syndicate' and 'fraud' in their names, but NO shared infrastructure
    for i in range(1, 5):
        g.add_transaction(
            Transaction(
                account_id=f"acc-syndicate-mule-{i}",
                device_id=f"dev-unique-{i}",
                ip_address=f"10.0.0.{i}",
                card_id=f"card-unique-{i}",
                merchant_id=f"merch-unique-{i}",
                amount=100.0,
                is_fraud=True,  # ground truth label must be ignored by topology discovery
            )
        )

    rings = discover_fraud_rings(g, min_accounts=3, min_risk_threshold=0.50)
    assert len(rings) == 0, "Accounts without shared topology must not form a fraud ring regardless of names."


def test_ring_discovery_positive_control_innocent_names_detected():
    """Positive Control: Accounts with innocent names sharing devices/IPs MUST be detected as a fraud ring."""
    g = EntityGraph()
    shared_dev = "dev-hardware-hub-01"
    shared_ip = "198.51.100.50"
    for i in range(1, 5):
        g.add_transaction(
            Transaction(
                account_id=f"acc-customer-{i}",
                device_id=shared_dev,
                ip_address=shared_ip,
                merchant_id="merch-store-01",
                amount=1500.0,
                is_fraud=False,  # labeled false, but topology is coordinated sharing
            )
        )

    rings = discover_fraud_rings(g, min_accounts=3, min_risk_threshold=0.50)
    assert len(rings) == 1
    assert set(rings[0].accounts) == {f"acc-customer-{i}" for i in range(1, 5)}
    assert shared_dev in rings[0].devices
    assert shared_ip in rings[0].ips


# ==============================================================================
# 3. EVIDENCE-BASED MATHEMATICAL RISK SCORING AUDIT
# ==============================================================================

def test_ring_risk_score_is_dynamically_computed():
    """Verify that _calculate_ring_risk produces varied scores depending on topology evidence."""
    # Scenario 1: Minimal cluster (3 accounts, 1 device, 1 IP, 1 merchant, low amount)
    score_low, ev_low = _calculate_ring_risk(
        accounts_count=3,
        shared_devices=["dev-1"],
        shared_ips=["ip-1"],
        shared_cards=[],
        merchants=["merch-1"],
        total_amount=500.0,
        tx_count=3,
        device_acc_count={"dev-1": 3},
        ip_acc_count={"ip-1": 3},
    )
    assert 0.65 <= score_low <= 0.80

    # Scenario 2: Large high-density syndicate (10 accounts, 3 devices, 2 IPs, 3 merchants, high amount)
    score_high, ev_high = _calculate_ring_risk(
        accounts_count=10,
        shared_devices=["dev-1", "dev-2", "dev-3"],
        shared_ips=["ip-1", "ip-2"],
        shared_cards=[],
        merchants=["merch-1", "merch-2", "merch-3"],
        total_amount=50000.0,
        tx_count=35,
        device_acc_count={"dev-1": 4, "dev-2": 4, "dev-3": 4},
        ip_acc_count={"ip-1": 6, "ip-2": 6},
    )
    assert score_high == 1.0
    assert len(ev_high) > len(ev_low)


# ==============================================================================
# 4. SOAR SAFETY POLICY & IDEMPOTENCY AUDIT
# ==============================================================================

def test_soar_fraud_policy_analyst_approval_and_idempotency():
    """Verify SOAR keeps FREEZE_ACCOUNT strictly analyst-gated and prevents duplicate actions."""
    sandbox = SOARSandboxState.get_instance()
    service = FraudService.get_instance()

    # Create coordinated syndicate transactions
    txs = []
    for i in range(1, 4):
        txs.append(
            Transaction(
                account_id=f"acc-synd-{i}",
                device_id="dev-shared-box",
                ip_address="203.0.113.10",
                merchant_id="merch-crypto",
                amount=3000.0,
            )
        )

    _, alerts = service.analyze_transactions(txs, trigger_soar=True)
    assert len(alerts) == 1
    alert = alerts[0]

    # Verify FREEZE_ACCOUNT is pending approval
    freeze_actions = [a for a in alert.mitigation_actions if a.action_type == "FREEZE_ACCOUNT"]
    assert len(freeze_actions) == 1
    assert freeze_actions[0].status == "PENDING_APPROVAL"

    target_acc = freeze_actions[0].target
    assert sandbox.is_account_frozen(target_acc) is False

    # Second SOAR evaluation on the same alert must be idempotent (no duplicate actions added)
    alert_replayed, actions_replayed = service.soar_engine.evaluate_and_execute(alert)
    assert len(actions_replayed) == 0, "Idempotency violated: duplicate action executed on alert replay."
    freeze_in_sandbox = [
        a for a in sandbox.get_actions() if a.action_type == "FREEZE_ACCOUNT" and a.target == target_acc
    ]
    assert len(freeze_in_sandbox) == 1, "Idempotency violated: duplicate action registered in database."

    # Approve freeze
    approved = approve_action(freeze_actions[0].action_id, approved_by="senior_analyst")
    assert approved.status == "SUCCESS"
    assert sandbox.is_account_frozen(target_acc) is True


# ==============================================================================
# 5. API RESILIENCE & BOUNDARY CONDITION AUDIT
# ==============================================================================

def test_fraud_api_empty_transaction_payload(client: TestClient):
    """POST /api/v1/fraud/analyze with empty transactions list must return 200 with zero nodes."""
    res = client.post("/api/v1/fraud/analyze", json={"transactions": [], "trigger_soar": False})
    assert res.status_code == 200
    data = res.json()
    assert data["total_nodes"] == 0
    assert len(data["rings"]) == 0


def test_fraud_api_malformed_fields_validation(client: TestClient):
    """POST /api/v1/fraud/analyze with negative amount must return 422 Unprocessable Entity."""
    res = client.post(
        "/api/v1/fraud/analyze",
        json={"transactions": [{"account_id": "acc-bad", "amount": -50.0}]},
    )
    assert res.status_code == 422


def test_fraud_api_empty_graph_endpoints(client: TestClient):
    """Verify status, rings, and graph endpoints return clean schemas when graph is empty."""
    res_status = client.get("/api/v1/fraud/status")
    assert res_status.status_code == 200
    assert res_status.json()["total_nodes"] == 0

    res_rings = client.get("/api/v1/fraud/rings")
    assert res_rings.status_code == 200
    assert res_rings.json() == []

    res_graph = client.get("/api/v1/fraud/graph")
    assert res_graph.status_code == 200
    assert res_graph.json()["nodes"] == []
    assert res_graph.json()["edges"] == []

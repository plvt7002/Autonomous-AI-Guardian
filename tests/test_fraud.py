"""Comprehensive Unit and Integration Tests for Phase 6 AEGIS Fraud Ring Detection & Graph Neural Network."""

from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import uuid
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.fraud.detector import (
    GraphBaselineDetector,
    GraphSAGEDetector,
    UnifiedFraudDetector,
    map_score_to_risk_level,
)
from aegis.fraud.features import (
    FEATURE_NAMES,
    extract_account_features,
    extract_node_feature_vector,
)
from aegis.fraud.graph import EntityGraph
from aegis.fraud.model import (
    PYG_AVAILABLE,
    GraphSAGENet,
    build_pyg_data,
    load_gnn_model,
    save_gnn_model,
)
from aegis.fraud.rings import discover_fraud_rings
from aegis.fraud.schemas import (
    EntityType,
    FraudAnalyzeRequest,
    FraudBackendStatus,
    FraudDetectionResult,
    FraudRing,
    FraudRiskLevel,
    GraphVisualizationData,
    RelationType,
    Transaction,
)
from aegis.fraud.service import FraudService
from aegis.schemas.alert import AlertCategory, AlertSeverity, AlertStatus
from aegis.soar.approval import approve_action
from aegis.soar.state import SOARSandboxState
from scripts.generate_fraud_demo_data import generate_fraud_dataset


@pytest.fixture(autouse=True)
def clean_test_environment():
    """Ensure clean sandbox and fraud service state for every test."""
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()
    service = FraudService.get_instance()
    service.reset()
    yield
    sandbox.reset()
    service.reset()


@pytest.fixture
def sample_syndicate_transactions() -> list[Transaction]:
    """Fixture providing a deterministic 9-account fraud syndicate with shared infrastructure."""
    return generate_fraud_dataset(n_normal_accounts=10, n_fraud_accounts=8, seed=42)


# ==============================================================================
# 1. TRANSACTION SCHEMA & GRAPH CONSTRUCTION TESTS
# ==============================================================================

def test_transaction_schema_instantiation():
    """Verify Transaction schema with full and minimal fields."""
    tx_minimal = Transaction(
        account_id="acc-001",
        amount=150.0,
    )
    assert tx_minimal.transaction_id.startswith("tx-")
    assert tx_minimal.amount == 150.0
    assert tx_minimal.currency == "USD"
    assert tx_minimal.device_id is None
    assert tx_minimal.ip_address is None

    tx_full = Transaction(
        transaction_id="tx-custom-99",
        account_id="acc-002",
        card_id="card-1234",
        device_id="dev-abc",
        ip_address="198.51.100.2",
        merchant_id="merch-xyz",
        amount=500.0,
        channel="mobile",
        is_fraud=True,
    )
    assert tx_full.transaction_id == "tx-custom-99"
    assert tx_full.card_id == "card-1234"
    assert tx_full.is_fraud is True


def test_graph_construction_and_node_edge_types():
    """Verify EntityGraph builds correct node types and relational edges."""
    graph = EntityGraph()
    tx = Transaction(
        account_id="acc-alpha",
        device_id="dev-mobile-01",
        ip_address="203.0.113.5",
        card_id="card-9999",
        merchant_id="merch-store-01",
        target_account_id="acc-beta",
        amount=250.0,
    )
    graph.add_transaction(tx)

    n_nodes, n_edges = graph.size()
    assert n_nodes == 6  # 2 accounts (alpha, beta), device, ip, card, merchant
    assert n_edges == 5  # used_device, used_ip, used_card, transacted_with, transacted

    # Verify node types
    assert graph.graph.nodes["acc:acc-alpha"]["entity_type"] == EntityType.ACCOUNT.value
    assert graph.graph.nodes["dev:dev-mobile-01"]["entity_type"] == EntityType.DEVICE.value
    assert graph.graph.nodes["ip:203.0.113.5"]["entity_type"] == EntityType.IP.value
    assert graph.graph.nodes["card:card-9999"]["entity_type"] == EntityType.CARD.value
    assert graph.graph.nodes["merch:merch-store-01"]["entity_type"] == EntityType.MERCHANT.value
    assert graph.graph.nodes["acc:acc-beta"]["entity_type"] == EntityType.ACCOUNT.value


def test_duplicate_entity_deduplication_and_weight_increment():
    """Verify multiple transactions with same entity deduplicate and aggregate weights."""
    graph = EntityGraph()
    tx1 = Transaction(account_id="acc-001", device_id="dev-001", merchant_id="merch-01", amount=100.0)
    tx2 = Transaction(account_id="acc-001", device_id="dev-001", merchant_id="merch-01", amount=200.0)

    graph.add_transaction(tx1)
    graph.add_transaction(tx2)

    assert graph.graph.number_of_nodes() == 3  # acc-001, dev-001, merch-01
    assert graph.graph.number_of_edges() == 2

    # Verify weight accumulated
    edge_data = graph.graph["acc:acc-001"]["merch:merch-01"]
    assert edge_data["weight"] == 300.0
    assert edge_data["count"] == 2


# ==============================================================================
# 2. FEATURE EXTRACTION & NO LEAKAGE INVARIANTS
# ==============================================================================

def test_graph_feature_calculation_and_no_target_leakage():
    """Verify feature vectors contain graph topology and strictly no target label leakage."""
    graph = EntityGraph()
    # 2 accounts sharing 1 device
    tx1 = Transaction(account_id="acc-A", device_id="dev-shared", amount=100.0, is_fraud=True)
    tx2 = Transaction(account_id="acc-B", device_id="dev-shared", amount=300.0, is_fraud=True)

    graph.add_transaction(tx1)
    graph.add_transaction(tx2)

    feat_A = extract_account_features("acc-A", graph)
    assert feat_A["degree"] == 1.0
    assert feat_A["unique_devices"] == 1.0
    assert feat_A["shared_devices_count"] == 1.0
    assert feat_A["tx_count"] == 1.0
    assert feat_A["log_total_amount"] > 0.0

    # Ensure no label leakage
    assert "is_fraud" not in feat_A
    assert "label" not in feat_A

    vec = extract_node_feature_vector("acc:acc-A", graph)
    assert vec.shape == (len(FEATURE_NAMES),)
    assert vec.dtype == "float32"


# ==============================================================================
# 3. FRAUD RING DISCOVERY & BASELINE SCORING TESTS
# ==============================================================================

def test_graph_baseline_detector_scoring():
    """Verify GraphBaselineDetector produces deterministic risk scores in [0, 1]."""
    graph = EntityGraph()
    # Normal user
    graph.add_transaction(Transaction(account_id="acc-normal", device_id="dev-alone", amount=50.0))
    # Fraud ring accounts sharing device and IP
    for i in range(1, 5):
        graph.add_transaction(
            Transaction(
                account_id=f"acc-syndicate-{i}",
                device_id="dev-shared-mule",
                ip_address="203.0.113.99",
                merchant_id="merch-crypto",
                amount=1500.0,
            )
        )

    detector = GraphBaselineDetector()
    scores, risk_levels = detector.score_accounts(graph)

    # Normal user should have LOW score
    assert scores["acc-normal"] < 0.35
    assert risk_levels["acc-normal"] == FraudRiskLevel.LOW

    # Syndicate accounts should have HIGH/CRITICAL score
    for i in range(1, 5):
        acc = f"acc-syndicate-{i}"
        assert scores[acc] >= 0.65
        assert risk_levels[acc] in [FraudRiskLevel.HIGH, FraudRiskLevel.CRITICAL]


def test_discover_fraud_rings_with_evidence():
    """Verify discover_fraud_rings identifies cluster members, shared infra, and concrete evidence."""
    graph = EntityGraph()
    # Create 4 accounts sharing a device and an IP
    for i in range(1, 5):
        graph.add_transaction(
            Transaction(
                account_id=f"acc-mule-{i}",
                device_id="dev-proxy-box",
                ip_address="203.0.113.77",
                merchant_id="merch-gold",
                amount=2000.0,
            )
        )

    rings = discover_fraud_rings(graph, min_accounts=3, min_risk_threshold=0.50)
    assert len(rings) >= 1
    ring = rings[0]

    assert len(ring.accounts) == 4
    assert "dev-proxy-box" in ring.devices
    assert "203.0.113.77" in ring.ips
    assert ring.risk_score >= 0.70
    assert ring.risk_level in [FraudRiskLevel.HIGH, FraudRiskLevel.CRITICAL]
    assert len(ring.evidence) >= 2


def test_map_score_to_risk_level():
    """Verify score mapping boundaries."""
    assert map_score_to_risk_level(0.95) == FraudRiskLevel.CRITICAL
    assert map_score_to_risk_level(0.70) == FraudRiskLevel.HIGH
    assert map_score_to_risk_level(0.50) == FraudRiskLevel.MEDIUM
    assert map_score_to_risk_level(0.20) == FraudRiskLevel.LOW


# ==============================================================================
# 4. GRAPHSAGE MODEL & PYG CONVERSION TESTS
# ==============================================================================

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric is not available in environment")
def test_graphsage_model_forward_and_save_load(tmp_path):
    """Verify GraphSAGENet architecture, forward pass, saving, and loading."""
    graph = EntityGraph()
    for i in range(1, 6):
        graph.add_transaction(Transaction(account_id=f"acc-{i}", device_id="dev-shared", amount=100.0 * i))

    data = build_pyg_data(graph)
    assert data is not None
    assert data.x.shape[1] == 10

    model = GraphSAGENet(in_channels=10, hidden_dim=16, out_channels=1)
    model.eval()

    logits = model(data.x, data.edge_index)
    assert logits.shape[0] == data.x.shape[0]

    # Test save and load
    model_file = str(tmp_path / "test_graphsage.pt")
    save_gnn_model(model, model_file)

    loaded = load_gnn_model(model_file, in_channels=10, hidden_dim=16)
    assert loaded is not None


def test_unified_fraud_detector_backend_selection():
    """Verify UnifiedFraudDetector reports active backend correctly."""
    detector = UnifiedFraudDetector(preferred_backend="graph_baseline")
    assert detector.get_active_backend() == "graph_baseline"


# ==============================================================================
# 5. FRAUD SERVICE, SOAR INTEGRATION & APPROVAL WORKFLOW TESTS
# ==============================================================================

def test_fraud_service_end_to_end_and_soar_integration(sample_syndicate_transactions):
    """Verify FraudService discovers syndicate, creates Alert, and executes SOAR actions."""
    sandbox = SOARSandboxState.get_instance()
    service = FraudService()

    result, alerts = service.analyze_transactions(sample_syndicate_transactions, trigger_soar=True)

    assert result.total_nodes > 20
    assert len(result.rings) >= 1
    assert len(alerts) >= 1

    fraud_alert = alerts[0]
    assert fraud_alert.category == AlertCategory.FRAUD_RING
    assert fraud_alert.severity in [AlertSeverity.CRITICAL, AlertSeverity.HIGH]
    assert fraud_alert.fraud_context is not None
    assert fraud_alert.fraud_context.account_id is not None

    # Verify SOAR attached actions
    action_types = [a.action_type for a in fraud_alert.mitigation_actions]
    assert "MFA_REQUIRED" in action_types
    assert "FREEZE_ACCOUNT" in action_types

    # MFA_REQUIRED is auto-executed
    mfa_act = next(a for a in fraud_alert.mitigation_actions if a.action_type == "MFA_REQUIRED")
    assert mfa_act.status == "SUCCESS"
    assert sandbox.is_mfa_required(mfa_act.target) is True

    # FREEZE_ACCOUNT is pending approval
    freeze_act = next(a for a in fraud_alert.mitigation_actions if a.action_type == "FREEZE_ACCOUNT")
    assert freeze_act.status == "PENDING_APPROVAL"
    assert sandbox.is_account_frozen(freeze_act.target) is False

    # Analyst approves freeze
    approved = approve_action(freeze_act.action_id, approved_by="fraud_analyst_test")
    assert approved.status == "SUCCESS"
    assert sandbox.is_account_frozen(freeze_act.target) is True


def test_alert_id_uniqueness_across_fraud_runs():
    """Verify each detected fraud ring alert gets a globally unique ID."""
    service = FraudService()
    txs_1 = generate_fraud_dataset(n_normal_accounts=5, n_fraud_accounts=4, seed=1)
    txs_2 = generate_fraud_dataset(n_normal_accounts=5, n_fraud_accounts=4, seed=2)

    _, alerts_1 = service.analyze_transactions(txs_1, trigger_soar=False)
    _, alerts_2 = service.analyze_transactions(txs_2, trigger_soar=False)

    all_alert_ids = [a.id for a in alerts_1 + alerts_2]
    assert len(all_alert_ids) == len(set(all_alert_ids))


def test_missing_data_resilience():
    """Verify graph builder and detector handle transactions with null/empty fields gracefully."""
    graph = EntityGraph()
    txs = [
        Transaction(account_id="acc-null-dev", device_id=None, ip_address=None, amount=10.0),
        Transaction(account_id="acc-empty-str", device_id="", ip_address="   ", amount=20.0),
        Transaction(account_id="acc-no-merch", merchant_id=None, amount=30.0),
    ]
    graph.add_transactions(txs)

    detector = GraphBaselineDetector()
    scores, levels = detector.score_accounts(graph)
    assert len(scores) == 3
    for acc in ["acc-null-dev", "acc-empty-str", "acc-no-merch"]:
        assert acc in scores


# ==============================================================================
# 6. FASTAPI FRAUD REST ENDPOINTS TESTS
# ==============================================================================

def test_fraud_api_status(client: TestClient):
    """Test GET /api/v1/fraud/status endpoint."""
    res = client.get("/api/v1/fraud/status")
    assert res.status_code == 200
    data = res.json()
    assert "active_backend" in data
    assert "pyg_available" in data
    assert data["mode"] == "sandbox_simulated"


def test_fraud_api_analyze(client: TestClient):
    """Test POST /api/v1/fraud/analyze endpoint."""
    txs = [
        {"account_id": "acc-api-01", "device_id": "dev-shared-api", "amount": 100.0},
        {"account_id": "acc-api-02", "device_id": "dev-shared-api", "amount": 200.0},
        {"account_id": "acc-api-03", "device_id": "dev-shared-api", "amount": 300.0},
    ]
    res = client.post("/api/v1/fraud/analyze", json={"transactions": txs, "trigger_soar": True})
    assert res.status_code == 200
    data = res.json()
    assert data["total_nodes"] >= 4
    assert len(data["account_scores"]) >= 3


def test_fraud_api_rings_and_graph(client: TestClient):
    """Test GET /api/v1/fraud/rings and GET /api/v1/fraud/graph."""
    # Query rings
    res_rings = client.get("/api/v1/fraud/rings")
    assert res_rings.status_code == 200
    assert isinstance(res_rings.json(), list)

    # Query graph visualization data
    res_graph = client.get("/api/v1/fraud/graph")
    assert res_graph.status_code == 200
    graph_data = res_graph.json()
    assert "nodes" in graph_data
    assert "edges" in graph_data


def test_fraud_api_account_profile_and_404(client: TestClient):
    """Test GET /api/v1/fraud/accounts/{id} with existing and non-existent accounts."""
    # Seed account
    client.post(
        "/api/v1/fraud/analyze",
        json={"transactions": [{"account_id": "acc-profile-test", "amount": 50.0}]},
    )

    # Existing
    res = client.get("/api/v1/fraud/accounts/acc-profile-test")
    assert res.status_code == 200
    data = res.json()
    assert data["account_id"] == "acc-profile-test"

    # Non-existent
    res_404 = client.get("/api/v1/fraud/accounts/acc-nonexistent-999")
    assert res_404.status_code == 404


def test_demo_fraud_script_runs_offline():
    """Verify scripts/demo_fraud.py executes with code 0."""
    result = subprocess.run(
        [sys.executable, "scripts/demo_fraud.py"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0
    assert "AEGIS FRAUD RING DETECTION & GRAPH NEURAL NETWORK DEMO" in result.stdout
    assert "DEMO / SYNTHETIC FRAUD DATA" in result.stdout
    assert "PHASE 6 FRAUD RING DETECTION DEMO FINISHED SUCCESSFULLY" in result.stdout

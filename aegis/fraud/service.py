"""Orchestration service for transaction ingestion, graph scoring, fraud ring discovery, and SOAR mitigation."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import uuid

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.fraud.detector import UnifiedFraudDetector
from aegis.fraud.graph import EntityGraph
from aegis.fraud.model import PYG_AVAILABLE
from aegis.fraud.rings import discover_fraud_rings
from aegis.fraud.schemas import (
    FraudBackendStatus,
    FraudDetectionResult,
    FraudRing,
    FraudRiskLevel,
    GraphVisualizationData,
    Transaction,
)
from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AlertStatus,
    FraudContext,
    MitreAttackMapping,
)
from aegis.soar.engine import SOAREngine
from aegis.soar.state import SOARSandboxState

logger = get_logger("fraud.service")


class FraudService:
    """End-to-end service coordinating transaction ingestion, graph analytics, and response actions."""

    _instance: Optional["FraudService"] = None

    def __init__(
        self,
        entity_graph: Optional[EntityGraph] = None,
        detector: Optional[UnifiedFraudDetector] = None,
        soar_engine: Optional[SOAREngine] = None,
    ):
        settings = get_settings()
        self.graph = entity_graph or EntityGraph()
        self.detector = detector or UnifiedFraudDetector()
        self.soar_engine = soar_engine or SOAREngine()
        self.rings: List[FraudRing] = []

    def seed_demo_scenario(self, force: bool = False) -> None:
        """Seed deterministic illustrative fraud syndicate scenario if graph is empty or forced."""
        if not force and self.graph.size()[0] > 0:
            return
        try:
            from scripts.generate_fraud_demo_data import generate_fraud_dataset
            txs = generate_fraud_dataset(n_normal_accounts=20, n_fraud_accounts=9, seed=42)
            self.analyze_transactions(txs, trigger_soar=False)
            logger.info(f"[FRAUD_SEEDED] Initialized illustrative fraud scenario ({self.graph.size()[0]} nodes, {self.graph.size()[1]} edges).")
        except Exception as exc:
            logger.warning(f"[FRAUD_SEED_WARN] Could not pre-seed fraud scenario: {exc}")

    @classmethod
    def get_instance(cls) -> "FraudService":
        """Singleton accessor for FraudService."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def analyze_transactions(
        self,
        transactions: List[Transaction],
        trigger_soar: bool = True,
    ) -> Tuple[FraudDetectionResult, List[Alert]]:
        """Ingest transactions, update graph, execute risk scoring, discover rings, and trigger SOAR."""
        # 1. Ingest into graph
        if transactions:
            self.graph.add_transactions(transactions)

        # 2. Score accounts via active detector
        scores, risk_levels, backend = self.detector.score_accounts(self.graph)

        # 3. Discover coordinated fraud rings
        settings = get_settings()
        self.rings = discover_fraud_rings(
            self.graph,
            min_accounts=settings.FRAUD_RING_MIN_ACCOUNTS,
            min_risk_threshold=settings.FRAUD_RING_RISK_THRESHOLD,
        )

        # 4. Attach ring IDs to graph nodes for visualization
        for ring in self.rings:
            for acc in ring.accounts:
                self.graph.set_account_risk_score(acc, ring.risk_score, ring_id=ring.ring_id)

        # 5. Generate Fraud Alerts and Trigger SOAR Mitigation
        alerts: List[Alert] = []
        for ring in self.rings:
            alert = self._create_fraud_alert(ring, backend)
            if trigger_soar and self.soar_engine:
                try:
                    alert, _ = self.soar_engine.evaluate_and_execute(alert)
                    logger.info(
                        f"[FRAUD_SOAR_TRIGGERED] alert_id={alert.id} ring_id={ring.ring_id} "
                        f"actions={len(alert.mitigation_actions)}"
                    )
                except Exception as e:
                    logger.error(f"[FRAUD_SOAR_ERROR] SOAR execution failed for ring {ring.ring_id}: {e}")
            alerts.append(alert)

        n_nodes, n_edges = self.graph.size()
        result = FraudDetectionResult(
            backend=backend,
            account_scores=scores,
            account_risk_levels=risk_levels,
            rings=self.rings,
            total_nodes=n_nodes,
            total_edges=n_edges,
            timestamp=datetime.now(timezone.utc),
        )
        return result, alerts

    def _create_fraud_alert(self, ring: FraudRing, backend: str) -> Alert:
        """Construct standard AEGIS Alert for a detected fraud ring."""
        primary_account = ring.accounts[0] if ring.accounts else "acc-unknown"
        sev = AlertSeverity.CRITICAL if ring.risk_score >= 0.80 else AlertSeverity.HIGH

        alert = Alert(
            id=f"alert-fraud-{uuid.uuid4().hex[:12]}",
            event_id=ring.ring_id,
            timestamp=datetime.now(timezone.utc),
            title=f"Fraud Ring: Coordinated Multi-Account Syndicate Detected ({ring.ring_id})",
            description=(
                f"Coordinated fraud cluster identified involving {len(ring.accounts)} member accounts, "
                f"{len(ring.devices)} shared devices, and {len(ring.ips)} shared IPs with ${ring.total_amount:,.2f} total volume."
            ),
            source=f"fraud_graph_engine ({backend})",
            category=AlertCategory.FRAUD_RING,
            severity=sev,
            status=AlertStatus.NEW,
            confidence_score=ring.risk_score,
            fraud_context=FraudContext(
                account_id=primary_account,
                amount=ring.total_amount,
                fraud_score=ring.risk_score,
                ring_id=ring.ring_id,
                related_entities=list(set(ring.accounts + ring.devices + ring.ips + ring.cards)),
            ),
            mitre_attack=[],
            metadata={
                "fraud_ring": ring.model_dump(mode="json"),
                "detection_backend": backend,
                "account_id": primary_account,
                "enrichment": {"severity_score": round(ring.risk_score * 100.0, 1)},
            },
        )
        return alert

    def get_status(self) -> FraudBackendStatus:
        """Return operational status of the fraud detection backend and graph store."""
        settings = get_settings()
        active_backend = self.detector.get_active_backend()
        model_loaded = (
            self.detector.gnn is not None and self.detector.gnn.is_ready()
            if self.detector.gnn else False
        )
        n_nodes, n_edges = self.graph.size()

        return FraudBackendStatus(
            active_backend=active_backend,
            pyg_available=PYG_AVAILABLE,
            model_loaded=model_loaded,
            model_path=settings.FRAUD_GNN_MODEL_PATH if model_loaded else None,
            total_nodes=n_nodes,
            total_edges=n_edges,
            total_rings=len(self.rings),
            mode="sandbox_simulated",
        )

    def get_visualization_data(self) -> GraphVisualizationData:
        """Return JSON visualization payload of current graph state."""
        return self.graph.to_visualization_data()

    def get_account_profile(self, account_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve complete graph and behavioral profile for a single account."""
        acc_node = self.graph.get_account_node_id(account_id)
        if not self.graph.graph.has_node(acc_node):
            return None

        node_data = self.graph.graph.nodes[acc_node]
        nbrs = self.graph.get_account_neighbors(account_id)
        shared = self.graph.get_shared_entity_counts(account_id)
        stats = self.graph.get_account_stats(account_id)

        # Find if account belongs to any discovered ring
        ring_membership = None
        for r in self.rings:
            if account_id in r.accounts:
                ring_membership = r.ring_id
                break

        return {
            "account_id": account_id,
            "risk_score": node_data.get("risk_score", 0.0),
            "ring_id": ring_membership,
            "transaction_count": stats["count"],
            "total_amount": stats["total_amount"],
            "connected_devices": nbrs["devices"],
            "connected_ips": nbrs["ips"],
            "connected_cards": nbrs["cards"],
            "connected_merchants": nbrs["merchants"],
            "shared_infrastructure": shared,
        }

    def reset(self) -> None:
        """Reset internal graph and ring cache."""
        self.graph.clear()
        self.rings.clear()
        logger.info("[FRAUD_SERVICE_RESET] Graph and rings cleared.")

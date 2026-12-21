"""Deterministic Baseline and GraphSAGE Node Fraud Risk Detectors."""

from typing import Dict, Optional, Tuple
import numpy as np
import torch

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.fraud.features import extract_account_features
from aegis.fraud.graph import EntityGraph
from aegis.fraud.model import PYG_AVAILABLE, GraphSAGENet, build_pyg_data, load_gnn_model
from aegis.fraud.schemas import FraudRiskLevel

logger = get_logger("fraud.detector")


def map_score_to_risk_level(score: float) -> FraudRiskLevel:
    """Map continuous [0, 1] fraud score to normalized risk level enum."""
    if score >= 0.80:
        return FraudRiskLevel.CRITICAL
    elif score >= 0.65:
        return FraudRiskLevel.HIGH
    elif score >= 0.40:
        return FraudRiskLevel.MEDIUM
    return FraudRiskLevel.LOW


class GraphBaselineDetector:
    """Deterministic graph topology heuristic risk detector using NetworkX."""

    def __init__(self):
        self.backend_name = "graph_baseline"

    def score_accounts(
        self,
        entity_graph: EntityGraph,
    ) -> Tuple[Dict[str, float], Dict[str, FraudRiskLevel]]:
        """Score each account based on entity sharing, structural centrality, and transaction velocity."""
        scores: Dict[str, float] = {}
        risk_levels: Dict[str, FraudRiskLevel] = {}

        accounts = entity_graph.get_accounts()
        for acc in accounts:
            feat = extract_account_features(acc, entity_graph)
            score = self._compute_baseline_score(feat)
            scores[acc] = round(score, 4)
            risk_levels[acc] = map_score_to_risk_level(score)
            entity_graph.set_account_risk_score(acc, score)

        return scores, risk_levels

    def _compute_baseline_score(self, feat: Dict[str, float]) -> float:
        """Deterministic risk scoring polynomial."""
        base = 0.05

        # 1. Device Sharing Risk (Weight: 0.40)
        shared_dev = feat.get("shared_devices_count", 0.0)
        dev_risk = min(0.40, 0.15 * shared_dev)

        # 2. IP Sharing Risk (Weight: 0.30)
        shared_ip = feat.get("shared_ips_count", 0.0)
        ip_risk = min(0.30, 0.10 * shared_ip)

        # 3. Multi-Merchant / Velocity Pattern (Weight: 0.15)
        merchants = feat.get("unique_merchants", 0.0)
        merch_risk = 0.10 if merchants >= 2 else 0.0

        # 4. Total Volume / Transaction Count (Weight: 0.10)
        tx_count = feat.get("tx_count", 0.0)
        tx_risk = min(0.10, 0.02 * tx_count)

        raw_score = base + dev_risk + ip_risk + merch_risk + tx_risk
        return min(1.0, max(0.0, raw_score))


class GraphSAGEDetector:
    """GraphSAGE GNN-based node classification detector."""

    def __init__(self, model: Optional[GraphSAGENet] = None, model_path: Optional[str] = None):
        if not PYG_AVAILABLE:
            raise RuntimeError("PyTorch Geometric is not installed.")

        settings = get_settings()
        path = model_path or settings.FRAUD_GNN_MODEL_PATH
        self.model = model or load_gnn_model(path, in_channels=10, hidden_dim=settings.FRAUD_GNN_HIDDEN_DIM)
        self.backend_name = "graphsage"

    def is_ready(self) -> bool:
        """Check if model is loaded and available for inference."""
        return self.model is not None

    def score_accounts(
        self,
        entity_graph: EntityGraph,
    ) -> Tuple[Dict[str, float], Dict[str, FraudRiskLevel]]:
        """Execute GNN forward pass on the entity graph and extract account scores."""
        if not self.is_ready():
            raise RuntimeError("GraphSAGE model is not initialized or trained.")

        data = build_pyg_data(entity_graph)
        if data is None or data.x.shape[0] == 0:
            return {}, {}

        self.model.eval()
        with torch.no_grad():
            logits = self.model(data.x, data.edge_index)
            probs = torch.sigmoid(logits).cpu().numpy()

        scores: Dict[str, float] = {}
        risk_levels: Dict[str, FraudRiskLevel] = {}

        accounts = entity_graph.get_accounts()
        for acc in accounts:
            acc_node = entity_graph.get_account_node_id(acc)
            if acc_node in data.node_to_idx:
                idx = data.node_to_idx[acc_node]
                score = float(probs[idx])
                scores[acc] = round(score, 4)
                risk_levels[acc] = map_score_to_risk_level(score)
                entity_graph.set_account_risk_score(acc, score)

        return scores, risk_levels


class UnifiedFraudDetector:
    """Unified detector dynamically selecting between GraphSAGE and GraphBaseline."""

    def __init__(self, preferred_backend: Optional[str] = None):
        settings = get_settings()
        self.preferred_backend = preferred_backend or settings.FRAUD_DETECTION_BACKEND
        self.baseline = GraphBaselineDetector()
        self.gnn: Optional[GraphSAGEDetector] = None

        if PYG_AVAILABLE and self.preferred_backend in ["auto", "graphsage"]:
            try:
                self.gnn = GraphSAGEDetector()
            except Exception as e:
                logger.warning(f"Could not initialize GraphSAGE ({e}). Falling back to baseline.")

    def get_active_backend(self) -> str:
        """Report which detector backend is currently active."""
        if self.preferred_backend == "graph_baseline":
            return "graph_baseline"
        if self.gnn and self.gnn.is_ready():
            return "graphsage"
        return "graph_baseline"

    def score_accounts(
        self,
        entity_graph: EntityGraph,
    ) -> Tuple[Dict[str, float], Dict[str, FraudRiskLevel], str]:
        """Score accounts using the active detector backend."""
        active_backend = self.get_active_backend()

        if active_backend == "graphsage" and self.gnn:
            try:
                scores, levels = self.gnn.score_accounts(entity_graph)
                return scores, levels, "graphsage"
            except Exception as e:
                logger.warning(f"GraphSAGE inference failed ({e}). Falling back to graph baseline.")

        scores, levels = self.baseline.score_accounts(entity_graph)
        return scores, levels, "graph_baseline"

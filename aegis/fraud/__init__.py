"""AEGIS Fraud Ring Detection & Graph Neural Network Package."""

from aegis.fraud.detector import (
    GraphBaselineDetector,
    GraphSAGEDetector,
    UnifiedFraudDetector,
    map_score_to_risk_level,
)
from aegis.fraud.features import (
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
    GraphEdgeViz,
    GraphNodeViz,
    GraphVisualizationData,
    RelationType,
    Transaction,
)
from aegis.fraud.service import FraudService

__all__ = [
    "Transaction",
    "EntityType",
    "RelationType",
    "FraudRiskLevel",
    "FraudRing",
    "FraudDetectionResult",
    "GraphNodeViz",
    "GraphEdgeViz",
    "GraphVisualizationData",
    "FraudBackendStatus",
    "FraudAnalyzeRequest",
    "EntityGraph",
    "extract_account_features",
    "extract_node_feature_vector",
    "discover_fraud_rings",
    "GraphBaselineDetector",
    "GraphSAGEDetector",
    "UnifiedFraudDetector",
    "map_score_to_risk_level",
    "GraphSAGENet",
    "PYG_AVAILABLE",
    "build_pyg_data",
    "save_gnn_model",
    "load_gnn_model",
    "FraudService",
]

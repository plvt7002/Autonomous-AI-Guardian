"""Pydantic schemas, enums, and data models for AEGIS Fraud Detection & Graph Intelligence."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field


class EntityType(str, Enum):
    """Entity types in the heterogeneous fraud graph."""
    ACCOUNT = "ACCOUNT"
    DEVICE = "DEVICE"
    CARD = "CARD"
    IP = "IP"
    MERCHANT = "MERCHANT"


class RelationType(str, Enum):
    """Relation/Edge types in the heterogeneous fraud graph."""
    USED_DEVICE = "USED_DEVICE"
    USED_IP = "USED_IP"
    USED_CARD = "USED_CARD"
    TRANSACTED_WITH = "TRANSACTED_WITH"
    TRANSACTED = "TRANSACTED"


class FraudRiskLevel(str, Enum):
    """Normalized risk tiers for fraud scoring."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Transaction(BaseModel):
    """Transaction event envelope supporting flexible financial telemetry."""
    transaction_id: str = Field(default_factory=lambda: f"tx-{uuid.uuid4().hex[:12]}", description="Unique transaction ID")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Transaction timestamp")
    account_id: str = Field(..., description="Originating account or user ID")
    card_id: Optional[str] = Field(default=None, description="Payment card / instrument token")
    device_id: Optional[str] = Field(default=None, description="Device fingerprint or hardware identifier")
    ip_address: Optional[str] = Field(default=None, description="Source IP address used during transaction")
    merchant_id: Optional[str] = Field(default=None, description="Destination merchant or receiver identifier")
    target_account_id: Optional[str] = Field(default=None, description="Beneficiary account ID (for P2P transfers)")
    amount: float = Field(default=0.0, ge=0.0, description="Transaction monetary amount")
    currency: str = Field(default="USD", description="ISO 4217 Currency Code")
    channel: str = Field(default="web", description="Channel e.g. web, mobile, api, pos")
    is_fraud: Optional[bool] = Field(default=None, description="Ground truth or historical label if available")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Extensible contextual metadata")


class FraudRing(BaseModel):
    """Discovered suspicious coordinated fraud syndicate or cluster."""
    ring_id: str = Field(default_factory=lambda: f"ring-{uuid.uuid4().hex[:8]}", description="Unique ring identifier")
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Composite ring risk score (0-1)")
    risk_level: FraudRiskLevel = Field(..., description="Risk tier: LOW, MEDIUM, HIGH, CRITICAL")
    accounts: List[str] = Field(default_factory=list, description="Member account IDs")
    devices: List[str] = Field(default_factory=list, description="Shared device IDs")
    ips: List[str] = Field(default_factory=list, description="Shared IP addresses")
    cards: List[str] = Field(default_factory=list, description="Shared payment card tokens")
    merchants: List[str] = Field(default_factory=list, description="Associated merchants")
    transaction_count: int = Field(default=0, description="Total transactions within cluster")
    total_amount: float = Field(default=0.0, description="Total transacted volume within cluster")
    evidence: List[str] = Field(default_factory=list, description="Concrete graph topology evidence")
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Detection timestamp")


class GraphNodeViz(BaseModel):
    """Frontend-ready node structure for graph visualization."""
    id: str
    label: str
    type: str
    risk_score: float = 0.0
    ring_id: Optional[str] = None
    properties: Dict[str, Any] = Field(default_factory=dict)


class GraphEdgeViz(BaseModel):
    """Frontend-ready edge structure for graph visualization."""
    source: str
    target: str
    type: str
    weight: float = 1.0
    properties: Dict[str, Any] = Field(default_factory=dict)


class GraphVisualizationData(BaseModel):
    """Graph topology payload ready for SOC visualizer or D3/Cytoscape rendering."""
    nodes: List[GraphNodeViz] = Field(default_factory=list)
    edges: List[GraphEdgeViz] = Field(default_factory=list)


class FraudDetectionResult(BaseModel):
    """Complete summary of a graph fraud analysis run."""
    backend: str = Field(..., description="Active engine: 'graphsage' or 'graph_baseline'")
    account_scores: Dict[str, float] = Field(default_factory=dict, description="Account ID -> fraud score (0-1)")
    account_risk_levels: Dict[str, FraudRiskLevel] = Field(default_factory=dict, description="Account ID -> risk tier")
    rings: List[FraudRing] = Field(default_factory=list, description="Discovered coordinated fraud rings")
    total_nodes: int = 0
    total_edges: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class FraudBackendStatus(BaseModel):
    """Operational status report of the fraud engine and graph stores."""
    active_backend: str = Field(..., description="'graphsage' or 'graph_baseline'")
    pyg_available: bool = Field(..., description="Whether PyTorch Geometric is installed and functional")
    model_loaded: bool = Field(default=False, description="Whether trained GNN model artifact is loaded")
    model_path: Optional[str] = None
    total_nodes: int = 0
    total_edges: int = 0
    total_rings: int = 0
    mode: str = "sandbox_simulated"


class FraudAnalyzeRequest(BaseModel):
    """Payload for analyzing a batch of transactions or evaluating the active graph."""
    transactions: List[Transaction] = Field(default_factory=list, description="Transactions to ingest and analyze")
    trigger_soar: bool = Field(default=True, description="Whether to automatically evaluate SOAR on high-risk fraud alerts")

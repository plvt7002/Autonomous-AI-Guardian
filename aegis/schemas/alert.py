"""Common Alert and Detection schemas for AEGIS."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field


class AlertSeverity(str, Enum):
    """Normalized severity levels for alerts."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertStatus(str, Enum):
    """Lifecycle status of an alert."""
    NEW = "NEW"
    ENRICHED = "ENRICHED"
    INVESTIGATING = "INVESTIGATING"
    MITIGATED = "MITIGATED"
    CLOSED = "CLOSED"
    ESCALATED = "ESCALATED"


class AlertCategory(str, Enum):
    """Categorization of cybersecurity and fraud alerts."""
    NETWORK_INTRUSION = "NETWORK_INTRUSION"
    FRAUD_RING = "FRAUD_RING"
    ANOMALOUS_ACCESS = "ANOMALOUS_ACCESS"
    MALWARE_C2 = "MALWARE_C2"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    CREDENTIAL_STUFFING = "CREDENTIAL_STUFFING"
    SUSPICIOUS_TRANSACTION = "SUSPICIOUS_TRANSACTION"
    OTHER = "OTHER"


class MitreAttackMapping(BaseModel):
    """MITRE ATT&CK framework mapping."""
    tactic_id: str = Field(..., description="MITRE Tactic ID, e.g. TA0001")
    tactic_name: str = Field(..., description="MITRE Tactic name, e.g. Initial Access")
    technique_id: str = Field(..., description="MITRE Technique ID, e.g. T1190")
    technique_name: str = Field(..., description="MITRE Technique name, e.g. Exploit Public-Facing App")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence in mapping (0-1)")


class ThreatIntelContext(BaseModel):
    """Enriched threat intelligence metadata."""
    source_ip: Optional[str] = Field(default=None, description="Source IP address")
    destination_ip: Optional[str] = Field(default=None, description="Destination IP address")
    domain: Optional[str] = Field(default=None, description="Domain name")
    file_hash: Optional[str] = Field(default=None, description="File SHA256/MD5 hash")
    reputation_score: Optional[float] = Field(default=None, ge=0.0, le=100.0, description="Reputation score (0-100)")
    threat_actors: List[str] = Field(default_factory=list, description="Associated threat actor groups")
    ioc_matches: List[str] = Field(default_factory=list, description="Matched Indicators of Compromise")
    cached: bool = Field(default=False, description="Whether data was served from cache/mock")


class FraudContext(BaseModel):
    """Contextual metadata for fraud ring / transaction alerts."""
    account_id: Optional[str] = Field(default=None, description="Impacted account ID")
    transaction_id: Optional[str] = Field(default=None, description="Flagged transaction ID")
    amount: Optional[float] = Field(default=None, description="Transaction amount")
    fraud_score: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="GNN / ML fraud score")
    ring_id: Optional[str] = Field(default=None, description="Associated fraud ring cluster ID")
    related_entities: List[str] = Field(default_factory=list, description="Related graph nodes/accounts/cards")


class MitigationAction(BaseModel):
    """Automated or manual SOAR mitigation action record."""
    action_id: str = Field(default_factory=lambda: f"act-{uuid.uuid4().hex[:12]}", description="Unique collision-resistant action ID")
    alert_id: Optional[str] = Field(default=None, description="Associated alert ID")
    event_id: Optional[str] = Field(default=None, description="Associated source event ID")
    action_type: str = Field(..., description="Type of action e.g. BLOCK_IP, ISOLATE_HOST, MFA_REQUIRED, FREEZE_ACCOUNT, NOTIFY")
    target: str = Field(..., description="Target entity e.g. 192.168.1.50 or host_01")
    status: str = Field(default="PENDING_APPROVAL", description="Status: PENDING_APPROVAL, APPROVED, REJECTED, EXECUTING, SUCCESS, FAILED, SKIPPED")
    approval_required: bool = Field(default=False, description="Whether human analyst approval is required")
    approved: Optional[bool] = Field(default=None, description="Approval verdict")
    approved_by: Optional[str] = Field(default=None, description="Analyst username or 'system_auto'")
    requested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Action creation timestamp")
    started_at: Optional[datetime] = Field(default=None, description="Action execution start timestamp")
    completed_at: Optional[datetime] = Field(default=None, description="Action completion timestamp")
    latency_ms: Optional[float] = Field(default=None, description="Measured execution latency in milliseconds")
    result: Optional[str] = Field(default=None, description="Action result summary or audit note")
    error: Optional[str] = Field(default=None, description="Error message if failed")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Action timestamp")
    details: Dict[str, Any] = Field(default_factory=dict, description="Action execution details or API response")


class Alert(BaseModel):
    """Core AEGIS Alert data model."""
    id: str = Field(default_factory=lambda: f"alert-{uuid.uuid4().hex[:12]}", description="Unique alert UUID")
    event_id: Optional[str] = Field(default=None, description="Originating network flow event identifier")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Alert generation timestamp")
    title: str = Field(..., min_length=3, description="Short alert title")
    description: str = Field(..., description="Detailed description of detected threat")
    source: str = Field(default="network_detector", description="Detection engine/source module")
    category: AlertCategory = Field(default=AlertCategory.NETWORK_INTRUSION, description="Alert category")
    severity: AlertSeverity = Field(default=AlertSeverity.MEDIUM, description="Normalized severity level")
    status: AlertStatus = Field(default=AlertStatus.NEW, description="Current alert lifecycle status")
    confidence_score: float = Field(default=0.8, ge=0.0, le=1.0, description="Detection confidence score (0-1)")
    raw_event: Dict[str, Any] = Field(default_factory=dict, description="Original raw event telemetry")
    mitre_attack: List[MitreAttackMapping] = Field(default_factory=list, description="Associated MITRE ATT&CK techniques")
    threat_intel: Optional[ThreatIntelContext] = Field(default=None, description="Threat intel enrichment data")
    fraud_context: Optional[FraudContext] = Field(default=None, description="Fraud-specific graph data")
    mitigation_actions: List[MitigationAction] = Field(default_factory=list, description="Executed or suggested SOAR actions")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional extensible metadata")


class AlertCreateRequest(BaseModel):
    """Schema for creating a new alert via API."""
    title: str
    description: str
    source: Optional[str] = "api_ingestion"
    category: Optional[AlertCategory] = AlertCategory.NETWORK_INTRUSION
    severity: Optional[AlertSeverity] = AlertSeverity.MEDIUM
    confidence_score: Optional[float] = 0.8
    raw_event: Optional[Dict[str, Any]] = None
    mitre_attack: Optional[List[MitreAttackMapping]] = None
    threat_intel: Optional[ThreatIntelContext] = None
    fraud_context: Optional[FraudContext] = None
    metadata: Optional[Dict[str, Any]] = None

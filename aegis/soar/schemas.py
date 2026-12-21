"""Pydantic schemas and enums for AEGIS SOAR Playbooks and Mitigation Actions."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field

from aegis.schemas.alert import MitigationAction


class ActionStatus(str, Enum):
    """Execution lifecycle status for a SOAR mitigation action."""
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTING = "EXECUTING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class ActionType(str, Enum):
    """Supported sandboxed mitigation action types."""
    BLOCK_IP = "BLOCK_IP"
    ISOLATE_HOST = "ISOLATE_HOST"
    MFA_REQUIRED = "MFA_REQUIRED"
    FREEZE_ACCOUNT = "FREEZE_ACCOUNT"
    NOTIFY = "NOTIFY"


class ApprovalMode(str, Enum):
    """Playbook execution approval policy."""
    AUTO = "auto"          # Autonomous execution for low-impact reversible actions (e.g. block IP, notify)
    ANALYST = "analyst"    # Human-in-the-loop analyst approval required for high-impact actions (e.g. isolate host, freeze account)


class SOARPlaybookCondition(BaseModel):
    """Conditions governing when a playbook triggers on an Alert."""
    attack_type: Optional[str] = Field(default=None, description="Exact or substring attack name match")
    technique_id: Optional[str] = Field(default=None, description="MITRE ATT&CK technique ID e.g. T1046, T1071")
    tactic_id: Optional[str] = Field(default=None, description="MITRE ATT&CK tactic ID e.g. TA0007, TA0040")
    alert_category: Optional[str] = Field(default=None, description="Alert category e.g. NETWORK_INTRUSION, FRAUD_RING")
    min_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Minimum detection confidence")
    min_severity: Optional[float] = Field(default=None, ge=0.0, le=100.0, description="Minimum composite severity score (0-100)")
    min_anomaly_score: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Minimum behavioral anomaly score")


class SOARPlaybook(BaseModel):
    """Declarative definition of a SOAR response playbook."""
    id: str = Field(default_factory=lambda: f"pb-{uuid.uuid4().hex[:8]}")
    name: str = Field(..., description="Unique playbook identifier / name")
    description: str = Field(..., description="Playbook purpose and operational objective")
    condition: SOARPlaybookCondition = Field(..., description="Trigger criteria")
    actions: List[ActionType] = Field(..., description="Ordered list of actions to execute")
    approval: ApprovalMode = Field(default=ApprovalMode.AUTO, description="Approval requirement (auto vs analyst)")
    enabled: bool = Field(default=True, description="Whether playbook is active")


class ActionApprovalRequest(BaseModel):
    """Payload for analyst approval or rejection of a pending mitigation action."""
    approved_by: Optional[str] = Field(default="soc_analyst", description="Analyst identifier")
    reason: Optional[str] = Field(default=None, description="Reason or justification for decision")

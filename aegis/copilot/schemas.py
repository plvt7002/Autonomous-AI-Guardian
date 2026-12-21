"""Pydantic schemas and data models for AEGIS LLM Cybersecurity Copilot."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field


class CopilotProviderType(str, Enum):
    """Supported LLM / Copilot Provider types."""
    OFFLINE_TEMPLATE = "offline_template"
    MOCK_LLM = "mock_llm"
    OPENAI = "openai"
    CUSTOM_HTTP = "custom_http"


class IncidentContext(BaseModel):
    """Strictly sanitized, structured representation of facts extracted from an AEGIS Alert.

    Contains ONLY empirical telemetry facts known to the deterministic AEGIS engine.
    """
    alert_id: str = Field(..., description="Unique alert identifier")
    event_id: Optional[str] = Field(default=None, description="Source event identifier")
    title: str = Field(..., description="Alert headline title")
    category: str = Field(..., description="Alert category (e.g. NETWORK_INTRUSION, FRAUD_RING)")
    severity: str = Field(..., description="Normalized severity level (LOW, MEDIUM, HIGH, CRITICAL)")
    confidence_score: float = Field(..., ge=0.0, le=1.0, description="Confidence score (0.0 - 1.0)")
    status: str = Field(..., description="Alert status (NEW, ENRICHED, MITIGATED, etc.)")
    timestamp: str = Field(..., description="Alert creation ISO timestamp")
    source: str = Field(..., description="Originating detector module")

    # Detection Telemetry Facts
    detection: Dict[str, Any] = Field(
        default_factory=dict,
        description="Empirical detection features, attack type, anomaly scores, and model metadata",
    )

    # Threat Intelligence Facts
    threat_intel: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Source/destination IP reputation, IOC matches, threat actors, and cache status",
    )

    # MITRE ATT&CK Mapping Facts
    mitre_attack: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Tactic names, technique IDs, technique names, and mapping confidence",
    )

    # SOAR Mitigation Actions Facts
    soar: Dict[str, Any] = Field(
        default_factory=dict,
        description="Matched playbooks, executed/staged actions, targets, status, and approval policy",
    )

    # Fraud Syndicate Facts (for FRAUD_RING / suspicious transactions)
    fraud: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Syndicate cluster ID, member accounts, shared hardware/IPs, volume, and graph evidence",
    )

    # Hash of canonical content for deterministic caching & change invalidation
    context_hash: str = Field(..., description="SHA-256 digest of sanitized incident facts")


class IncidentReport(BaseModel):
    """Structured, evidence-bounded incident investigation report produced by Copilot."""
    report_id: str = Field(default_factory=lambda: f"rep-{uuid.uuid4().hex[:12]}", description="Unique report ID")
    alert_id: str = Field(..., description="Associated alert ID")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Generation timestamp")
    provider: str = Field(..., description="Active Copilot backend: 'offline_template', 'mock_llm', 'openai', etc.")
    is_valid: bool = Field(default=True, description="Whether the report passed all hallucination and evidence guardrails")
    validation_notes: List[str] = Field(default_factory=list, description="Audit/guardrail validation findings")

    # Structured Report Sections
    executive_summary: str = Field(..., description="1. High-level summary of the event")
    detection_summary: str = Field(..., description="2. Deterministic detection classification and model attribution")
    observed_evidence: List[str] = Field(default_factory=list, description="3. Concrete observed empirical facts from telemetry")
    evidence_breakdown: List[str] = Field(default_factory=list, description="Alias for observed telemetry facts")
    analyst_interpretation: str = Field(default="", description="4. Cautious analyst interpretation derived strictly from observed facts")
    threat_intelligence: str = Field(..., description="5. Threat intelligence context and reputation breakdown")
    mitre_context: str = Field(..., description="6. MITRE ATT&CK tactical mapping and technique description")
    impact_and_risk: str = Field(..., description="7. Operational impact, asset exposure, and financial risk assessment")
    current_response: str = Field(..., description="8. Automated SOAR actions executed and pending approvals")
    recommended_analyst_next_steps: List[str] = Field(
        default_factory=list, description="9. Advisory containment, investigation, and verification next steps"
    )
    limitations_and_missing_info: List[str] = Field(
        default_factory=list, description="10. Telemetry gaps, missing logs, or unconfirmed hypotheses"
    )

    raw_markdown: Optional[str] = Field(default=None, description="Complete formatted Markdown rendering of the report")


class CopilotStatus(BaseModel):
    """Operational status of the AEGIS Copilot subsystem."""
    enabled: bool = Field(..., description="Whether external LLM calls are enabled")
    active_provider: str = Field(..., description="Current active provider ('offline_template', 'mock_llm', 'openai', etc.)")
    model: Optional[str] = Field(default=None, description="Configured LLM model name")
    api_key_configured: bool = Field(..., description="Whether a valid API key is present in environment")
    cached_reports_count: int = Field(default=0, description="Number of reports currently cached in local store")
    timeout_seconds: float = Field(default=10.0, description="Provider request timeout threshold")
    mode: str = "advisory_analyst_assistance"


class ReportGenerateRequest(BaseModel):
    """API payload for generating an incident report."""
    alert_id: Optional[str] = Field(default=None, description="Target Alert ID to retrieve and report on")
    alert: Optional[Dict[str, Any]] = Field(default=None, description="Direct Alert JSON payload if not in database")
    force_refresh: bool = Field(default=False, description="Bypass cache and force report regeneration")

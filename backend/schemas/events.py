"""NormalizedSecurityEvent schema for heterogeneous SOC log sources.

Unifies telemetry from firewall, auth/identity, DNS, and endpoint logs into a
single strongly typed Pydantic v2 model ready for alert deduplication,
correlation clustering, causal attack-path reconstruction, and SOAR response.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class SourceType(str, Enum):
    """Supported heterogeneous SOC telemetry sources."""

    FIREWALL = "firewall"
    AUTH = "auth"
    DNS = "dns"
    ENDPOINT = "endpoint"


class EventSeverity(str, Enum):
    """Normalized severity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NormalizedSecurityEvent(BaseModel):
    """Canonical normalized security event across firewall, auth, DNS, and endpoint telemetry."""

    model_config = ConfigDict(use_enum_values=True, str_strip_whitespace=True)

    event_id: str = Field(..., min_length=1, description="Deterministic unique event identifier")
    timestamp: datetime = Field(..., description="UTC event timestamp (ISO-8601)")
    source_type: SourceType = Field(
        ..., description="Telemetry source type: firewall | auth | dns | endpoint"
    )
    src_ip: Optional[str] = Field(default=None, description="Source IP address")
    dst_ip: Optional[str] = Field(default=None, description="Destination IP address")
    host: Optional[str] = Field(default=None, description="Affected or reporting hostname")
    user: Optional[str] = Field(default=None, description="Associated username or account")
    process_name: Optional[str] = Field(default=None, description="Process image or executable name")
    action: str = Field(..., min_length=1, description="Normalized event action (e.g. ALLOW, DENY, LOGON_FAILED, QUERY, EXEC)")
    severity: EventSeverity = Field(..., description="Normalized severity: LOW | MEDIUM | HIGH | CRITICAL")
    raw_signature: str = Field(..., min_length=1, description="Original signature, rule name, attack label, or event ID")
    mitre_tactic: Optional[str] = Field(default=None, description="Mapped MITRE ATT&CK tactic name")
    mitre_technique: Optional[str] = Field(default=None, description="Mapped MITRE ATT&CK technique ID (e.g. T1046)")

    # Optional lineage/enrichment fields useful for replay evaluation and correlation
    dataset: Optional[str] = Field(default=None, description="Originating dataset identifier (e.g. cicids2017, unsw_nb15, mordor, replay)")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Source-specific structured telemetry attributes")

    @field_validator("timestamp", mode="before")
    @classmethod
    def ensure_utc_datetime(cls, value: Any) -> datetime:
        """Parse ISO strings or naive datetimes and normalize to timezone-aware UTC."""
        if isinstance(value, str):
            raw = value.strip()
            if raw.endswith("Z"):
                raw = raw[:-1] + "+00:00"
            dt = datetime.fromisoformat(raw)
        elif isinstance(value, datetime):
            dt = value
        elif isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        else:
            raise ValueError(f"Unsupported timestamp format: {value!r}")

        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @field_validator("mitre_technique", mode="before")
    @classmethod
    def normalize_technique_id(cls, value: Optional[str]) -> Optional[str]:
        """Uppercase MITRE technique IDs and turn empty strings into None."""
        if value is None:
            return None
        cleaned = str(value).strip().upper()
        return cleaned if cleaned else None


class IngestionResult(BaseModel):
    """Summary returned by ingestion and parser endpoints."""

    dataset: str
    parser: str
    records_read: int
    events_ingested: int
    skipped_rows: int = 0
    by_source_type: Dict[str, int] = Field(default_factory=dict)
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_mitre_technique: Dict[str, int] = Field(default_factory=dict)
    sample_events: List[NormalizedSecurityEvent] = Field(default_factory=list)


class EventStats(BaseModel):
    """Aggregated statistics across currently ingested normalized events."""

    total_events: int
    by_source_type: Dict[str, int] = Field(default_factory=dict)
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_mitre_tactic: Dict[str, int] = Field(default_factory=dict)
    by_dataset: Dict[str, int] = Field(default_factory=dict)
    time_range_start: Optional[datetime] = None
    time_range_end: Optional[datetime] = None


class ReplayLoadRequest(BaseModel):
    """Request payload for loading the multi-stage replay dataset."""

    path: Optional[str] = Field(default=None, description="Optional override path to JSONL replay dataset")
    clear_existing: bool = Field(default=True, description="Clear in-memory event store before loading")
    limit: Optional[int] = Field(default=None, ge=1, le=50000, description="Optional cap on events to load")

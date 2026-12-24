"""Pydantic data schemas for Threat Intelligence, IOC extraction, MITRE ATT&CK mapping, and Severity calculation."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from aegis.schemas.alert import AlertSeverity


class IOCType(str, Enum):
    """Supported Indicator of Compromise (IOC) types."""
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    HOSTNAME = "hostname"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class IOCRecord(BaseModel):
    """Structured Indicator of Compromise extracted from telemetry or alert metadata."""
    type: str = Field(..., description="IOC type, e.g. ipv4, domain, sha256")
    value: str = Field(..., description="The indicator value, e.g. 192.168.1.100 or evil.com")
    source: str = Field(default="network_event", description="Origin field or sensor source")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence in IOC extraction (0-1)")
    is_private: bool = Field(default=False, description="True if IP address is RFC1918 / loopback / private")


class ThreatVerdict(str, Enum):
    """Standardized threat intelligence verdict levels."""
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"


class ThreatIntelResult(BaseModel):
    """Standardized threat intelligence evaluation result for an IOC."""
    ioc: str = Field(..., description="Indicator value queried")
    ioc_type: str = Field(default="ipv4", description="Indicator type queried")
    verdict: ThreatVerdict = Field(default=ThreatVerdict.UNKNOWN, description="Standardized reputation verdict")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Confidence in threat verdict (0-1)")
    source: str = Field(..., description="Data provider (e.g. AlienVault_OTX, LOCAL_CACHE, LOCAL_DEMO_INTELLIGENCE)")
    evidence: List[str] = Field(default_factory=list, description="Concrete observed threat evidence or feed notes")
    threat_actors: List[str] = Field(default_factory=list, description="Associated threat actor groups or campaigns")
    tags: List[str] = Field(default_factory=list, description="Categorization or malware tags")
    pulse_count: Optional[int] = Field(default=None, description="Number of OTX threat pulses or community reports")
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), description="Timestamp of lookup")
    cached: bool = Field(default=False, description="True if served from local cache")
    raw_details: Dict[str, Any] = Field(default_factory=dict, description="Raw provider response payload")


class MitreTechniqueMapping(BaseModel):
    """Detailed MITRE ATT&CK technique mapping record."""
    technique_id: str = Field(..., description="MITRE Technique ID, e.g. T1046")
    technique_name: str = Field(..., description="Official MITRE Technique Name")
    tactic_id: str = Field(..., description="MITRE Tactic ID, e.g. TA0007")
    tactic_name: str = Field(..., description="Official MITRE Tactic Name")
    rationale: str = Field(..., description="Specific justification for mapping the detected behavior")
    confidence: float = Field(default=0.90, ge=0.0, le=1.0, description="Confidence in mapping accuracy (0-1)")
    source: str = Field(default="MITRE ATT&CK", description="Framework reference source")
    kill_chain_stage: Optional[int] = Field(
        default=None,
        ge=1,
        le=7,
        description="Normalized cyber kill-chain stage order (1-7)",
    )


class SeverityCalculation(BaseModel):
    """Transparent severity calculation result."""
    score: float = Field(..., ge=0.0, le=100.0, description="Composite numeric severity score (0-100)")
    level: AlertSeverity = Field(..., description="Mapped severity level: LOW, MEDIUM, HIGH, CRITICAL")
    breakdown: Dict[str, float] = Field(default_factory=dict, description="Component score contributions")
    formula: str = Field(..., description="Human-readable formula explanation")

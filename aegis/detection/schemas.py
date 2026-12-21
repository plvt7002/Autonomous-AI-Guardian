"""Data schemas for the AEGIS Detection Engine."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field

from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AlertStatus,
    MitreAttackMapping,
)


class DetectionVerdict(str, Enum):
    """Normalized decision verdicts produced by the unified detection engine."""
    BENIGN = "benign"
    KNOWN_ATTACK = "known_attack"
    UNKNOWN_ANOMALY = "unknown_anomaly"
    ERROR = "error"


class FeatureExplanation(BaseModel):
    """Feature importance or reconstruction error attribution."""
    feature_name: str
    score: float
    description: Optional[str] = None


class SupervisedInferenceResult(BaseModel):
    """Output from the supervised known-attack classifier."""
    predicted_class: str
    confidence: float
    probabilities: Dict[str, float] = Field(default_factory=dict)
    top_features: List[FeatureExplanation] = Field(default_factory=list)
    model_name: str = "lightgbm"


class AnomalyInferenceResult(BaseModel):
    """Output from the unsupervised / behavioral anomaly detection models."""
    isolation_forest_score: float
    autoencoder_score: float
    fused_score: float
    is_anomaly: bool
    threshold: float
    top_reconstruction_errors: List[FeatureExplanation] = Field(default_factory=list)


class DetectionResult(BaseModel):
    """Unified detection decision record."""
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    verdict: str = Field(..., description="Verdict: benign, known_attack, unknown_anomaly, or error")
    attack_type: Optional[str] = Field(default=None, description="Predicted attack label or anomaly description")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Confidence in verdict (0-1)")
    anomaly_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Fused behavioral anomaly score (0-1)")
    is_known_attack: bool = Field(default=False, description="True if matched by supervised model")
    is_anomaly: bool = Field(default=False, description="True if flagged by anomaly detection")
    top_features: List[Dict[str, Any]] = Field(default_factory=list, description="Top explanatory features")
    model_used: str = Field(default="aegis_hybrid_engine", description="Primary model or ensemble used")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_event: Dict[str, Any] = Field(default_factory=dict, description="Input raw telemetry or features")
    details: Dict[str, Any] = Field(default_factory=dict, description="Intermediate model scores and diagnostics")

    def to_alert(self, alert_id: Optional[str] = None) -> Optional[Alert]:
        """Convert a non-benign DetectionResult into a Phase 1 Alert object."""
        if self.verdict == DetectionVerdict.BENIGN.value:
            return None

        # Severity determination
        if self.verdict == DetectionVerdict.KNOWN_ATTACK.value:
            severity = AlertSeverity.HIGH if self.confidence >= 0.85 else AlertSeverity.MEDIUM
            title = f"Known Network Intrusion: {self.attack_type or 'Malicious Flow'}"
            category = AlertCategory.NETWORK_INTRUSION
            desc = (
                f"Supervised classifier ({self.model_used}) flagged network traffic "
                f"as '{self.attack_type}' with {self.confidence * 100:.1f}% confidence."
            )
        else:
            # Previously unseen attack behavior / anomaly
            severity = AlertSeverity.HIGH if self.anomaly_score >= 0.85 else AlertSeverity.MEDIUM
            title = "Behavioral Anomaly: Previously Unseen Attack Behavior"
            category = AlertCategory.NETWORK_INTRUSION
            desc = (
                f"Behavioral anomaly engine flagged network telemetry deviating from baseline "
                f"with anomaly score of {self.anomaly_score * 100:.1f}%."
            )

        # Map common attack names to MITRE ATT&CK if available
        mitre_mappings: List[MitreAttackMapping] = []
        attack_str = (self.attack_type or "").lower()
        if "dos" in attack_str or "ddos" in attack_str:
            mitre_mappings.append(
                MitreAttackMapping(
                    tactic_id="TA0040",
                    tactic_name="Impact",
                    technique_id="T1498",
                    technique_name="Network Denial of Service",
                    confidence=0.90,
                )
            )
        elif "portscan" in attack_str or "scan" in attack_str:
            mitre_mappings.append(
                MitreAttackMapping(
                    tactic_id="TA0007",
                    tactic_name="Discovery",
                    technique_id="T1046",
                    technique_name="Network Service Discovery",
                    confidence=0.90,
                )
            )
        elif "bruteforce" in attack_str or "patator" in attack_str:
            mitre_mappings.append(
                MitreAttackMapping(
                    tactic_id="TA0006",
                    tactic_name="Credential Access",
                    technique_id="T1110",
                    technique_name="Brute Force",
                    confidence=0.90,
                )
            )
        elif "bot" in attack_str:
            mitre_mappings.append(
                MitreAttackMapping(
                    tactic_id="TA0011",
                    tactic_name="Command and Control",
                    technique_id="T1071",
                    technique_name="Application Layer Protocol",
                    confidence=0.85,
                )
            )

        assigned_alert_id = alert_id or f"alert-{uuid.uuid4().hex[:12]}"

        return Alert(
            id=assigned_alert_id,
            event_id=self.event_id,
            timestamp=self.timestamp,
            title=title,
            description=desc,
            source="detection_engine",
            category=category,
            severity=severity,
            status=AlertStatus.NEW,
            confidence_score=self.confidence if self.verdict == DetectionVerdict.KNOWN_ATTACK.value else self.anomaly_score,
            raw_event=self.raw_event,
            mitre_attack=mitre_mappings,
            metadata={
                "event_id": self.event_id,
                "verdict": self.verdict,
                "model_used": self.model_used,
                "anomaly_score": self.anomaly_score,
                "top_features": self.top_features,
            },
        )

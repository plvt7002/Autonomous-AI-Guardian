"""Tests for AEGIS base interfaces (Detector, Enricher, ResponseAction)."""

from typing import Any, Dict, Optional
import pytest

from aegis.interfaces.detector import BaseDetector
from aegis.interfaces.enricher import BaseEnricher
from aegis.interfaces.response import BaseResponseAction
from aegis.schemas.alert import Alert, AlertSeverity, MitigationAction, ThreatIntelContext


class DummyDetector(BaseDetector):
    """Test concrete implementation of BaseDetector."""

    def detect(self, event: Dict[str, Any]) -> Optional[Alert]:
        if event.get("suspicious"):
            return Alert(
                title="Dummy Anomaly",
                description="Detected dummy anomaly",
                source=self.name,
                severity=AlertSeverity.LOW,
                raw_event=event,
            )
        return None


class DummyEnricher(BaseEnricher):
    """Test concrete implementation of BaseEnricher."""

    def enrich(self, alert: Alert) -> Alert:
        alert.threat_intel = ThreatIntelContext(
            source_ip="192.168.1.100",
            reputation_score=75.0,
            cached=True,
        )
        return alert


class DummyResponseAction(BaseResponseAction):
    """Test concrete implementation of BaseResponseAction."""

    def can_handle(self, alert: Alert) -> bool:
        return alert.severity in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]

    def execute(self, alert: Alert) -> MitigationAction:
        return MitigationAction(
            action_type="TEST_ACTION",
            target="test_target",
            status="EXECUTED",
            details={"executed_by": self.name},
        )


def test_detector_interface():
    """Verify BaseDetector implementation behavior and batch processing."""
    detector = DummyDetector(name="dummy_detector")
    assert detector.name == "dummy_detector"

    # Single detection
    alert_none = detector.detect({"normal": True})
    assert alert_none is None

    alert_hit = detector.detect({"suspicious": True, "ip": "1.2.3.4"})
    assert alert_hit is not None
    assert alert_hit.title == "Dummy Anomaly"
    assert alert_hit.source == "dummy_detector"

    # Batch detection
    events = [
        {"suspicious": False},
        {"suspicious": True, "id": 1},
        {"suspicious": False},
        {"suspicious": True, "id": 2},
    ]
    batch_alerts = detector.detect_batch(events)
    assert len(batch_alerts) == 2


def test_enricher_interface():
    """Verify BaseEnricher implementation behavior."""
    enricher = DummyEnricher(name="dummy_enricher")
    assert enricher.name == "dummy_enricher"

    alert = Alert(title="Test Alert", description="Description")
    assert alert.threat_intel is None

    enriched_alert = enricher.enrich(alert)
    assert enriched_alert.threat_intel is not None
    assert enriched_alert.threat_intel.reputation_score == 75.0


def test_response_action_interface():
    """Verify BaseResponseAction execution and handling predicates."""
    action = DummyResponseAction(name="dummy_action")
    assert action.name == "dummy_action"

    low_alert = Alert(title="Low Sev", description="Desc", severity=AlertSeverity.LOW)
    crit_alert = Alert(title="Crit Sev", description="Desc", severity=AlertSeverity.CRITICAL)

    assert action.can_handle(low_alert) is False
    assert action.can_handle(crit_alert) is True

    result = action.execute(crit_alert)
    assert result.action_type == "TEST_ACTION"
    assert result.status == "EXECUTED"
    assert result.details["executed_by"] == "dummy_action"

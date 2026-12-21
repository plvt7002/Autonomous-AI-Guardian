"""Tests for AEGIS Pydantic Schemas."""

import json
from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertCreateRequest,
    AlertSeverity,
    AlertStatus,
    FraudContext,
    MitigationAction,
    MitreAttackMapping,
    ThreatIntelContext,
)


def test_alert_minimal_creation():
    """Verify Alert can be instantiated with only required fields and default values."""
    alert = Alert(
        title="Test Port Scan",
        description="Syn scan detected on host 10.0.0.5",
    )
    assert alert.id is not None
    assert alert.title == "Test Port Scan"
    assert alert.severity == AlertSeverity.MEDIUM
    assert alert.status == AlertStatus.NEW
    assert alert.category == AlertCategory.NETWORK_INTRUSION
    assert alert.confidence_score == 0.8
    assert isinstance(alert.timestamp, datetime)
    assert alert.mitre_attack == []
    assert alert.mitigation_actions == []


def test_alert_full_creation():
    """Verify Alert instantiation with complete threat intel, MITRE, fraud context, and mitigation."""
    alert = Alert(
        title="Cobalt Strike C2 Beacon",
        description="Periodic beaconing to known malicious C2 infrastructure.",
        source="network_detector",
        category=AlertCategory.MALWARE_C2,
        severity=AlertSeverity.CRITICAL,
        status=AlertStatus.ENRICHED,
        confidence_score=0.98,
        raw_event={"src_ip": "10.0.0.42", "dst_ip": "198.51.100.23", "dst_port": 443},
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0011",
                tactic_name="Command and Control",
                technique_id="T1071",
                technique_name="Application Layer Protocol",
                confidence=0.95,
            )
        ],
        threat_intel=ThreatIntelContext(
            source_ip="10.0.0.42",
            destination_ip="198.51.100.23",
            reputation_score=95.0,
            threat_actors=["APT29"],
            ioc_matches=["CobaltStrike_C2_IP"],
            cached=True,
        ),
        fraud_context=FraudContext(
            account_id="acc_9921",
            fraud_score=0.89,
            ring_id="ring_alpha",
            related_entities=["card_4111", "ip_198.51.100.23"],
        ),
        mitigation_actions=[
            MitigationAction(
                action_type="BLOCK_IP",
                target="198.51.100.23",
                status="EXECUTED",
                details={"rule_id": "fw_rule_99"},
            )
        ],
        metadata={"soc_analyst": "auto_guardian"},
    )

    assert alert.severity == AlertSeverity.CRITICAL
    assert len(alert.mitre_attack) == 1
    assert alert.mitre_attack[0].technique_id == "T1071"
    assert alert.threat_intel.threat_actors == ["APT29"]
    assert alert.fraud_context.ring_id == "ring_alpha"
    assert alert.mitigation_actions[0].action_type == "BLOCK_IP"


def test_alert_validation_errors():
    """Verify Pydantic validation rejects invalid ranges and missing fields."""
    # Missing required title
    with pytest.raises(ValidationError):
        Alert(description="Missing title field")

    # Invalid confidence score (> 1.0)
    with pytest.raises(ValidationError):
        Alert(title="Scan", description="Test", confidence_score=1.5)

    # Invalid confidence score (< 0.0)
    with pytest.raises(ValidationError):
        Alert(title="Scan", description="Test", confidence_score=-0.1)


def test_alert_json_roundtrip():
    """Verify Alert model can serialize to JSON and deserialize back cleanly."""
    alert = Alert(
        title="Data Exfiltration Attempt",
        description="High volume DNS tunneling observed.",
        category=AlertCategory.DATA_EXFILTRATION,
        severity=AlertSeverity.HIGH,
    )
    json_data = alert.model_dump_json()
    assert isinstance(json_data, str)

    parsed_dict = json.loads(json_data)
    reconstructed = Alert.model_validate(parsed_dict)
    assert reconstructed.id == alert.id
    assert reconstructed.title == alert.title
    assert reconstructed.category == AlertCategory.DATA_EXFILTRATION
    assert reconstructed.severity == AlertSeverity.HIGH


def test_alert_create_request_schema():
    """Verify AlertCreateRequest schema parses valid requests."""
    req = AlertCreateRequest(
        title="Suspicious Login",
        description="Login from unusual geolocation.",
        category=AlertCategory.ANOMALOUS_ACCESS,
        severity=AlertSeverity.LOW,
    )
    assert req.title == "Suspicious Login"
    assert req.source == "api_ingestion"


def test_alert_id_uniqueness_and_event_id():
    """Verify default Alert instances generate globally unique IDs and store event_id."""
    alerts = [
        Alert(title=f"Alert {i}", description="Test description", event_id=f"evt-{i:04d}")
        for i in range(100)
    ]
    ids = {a.id for a in alerts}
    # All 100 IDs must be distinct
    assert len(ids) == 100
    for a in alerts:
        assert a.id.startswith("alert-")
        assert a.event_id is not None
        assert a.event_id.startswith("evt-")

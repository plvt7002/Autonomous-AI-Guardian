"""Comprehensive unit and integration tests for AEGIS Threat Intelligence and MITRE ATT&CK Enrichment."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
import httpx
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.intelligence.attack_mapping import (
    MITRE_ATTACK_CATALOG,
    convert_to_alert_mitre_mappings,
    map_attack_to_mitre,
)
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.intelligence.enrich import ThreatIntelEnricher, enrich_alert
from aegis.intelligence.ioc import (
    extract_iocs_from_alert,
    extract_iocs_from_dict,
    filter_queryable_iocs,
    is_ip_private_or_reserved,
    is_valid_ipv4,
)
from aegis.intelligence.otx import OTXClient
from aegis.intelligence.schemas import (
    IOCRecord,
    IOCType,
    SeverityCalculation,
    ThreatIntelResult,
    ThreatVerdict,
)
from aegis.intelligence.severity import calculate_alert_severity
from aegis.schemas.alert import Alert, AlertCategory, AlertSeverity, AlertStatus
from aegis.streaming.consumer import AegisDetectionConsumer
from aegis.streaming.producer import AegisEventProducer


@pytest.fixture
def temp_cache(tmp_path):
    """Fixture providing an isolated temporary SQLite IOC cache."""
    db_file = tmp_path / "test_ioc_cache.db"
    cache = SQLiteIOCCache(db_path=str(db_file))
    cache.clear()
    return cache


# ==============================================================================
# 1. IOC EXTRACTION & DEDUPLICATION & PRIVATE IP FILTERING TESTS
# ==============================================================================

def test_ioc_extraction_and_deduplication():
    """Verify structured IOC extraction and deduplication from dictionaries."""
    data = {
        "src_ip": "192.168.1.50",
        "dst_ip": "203.0.113.10",
        "source_ip": "192.168.1.50",  # Duplicate
        "domain": "malicious-c2.test",
        "file_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ignore_me": 12345,
    }
    iocs = extract_iocs_from_dict(data, "test_source")
    assert len(iocs) == 4  # 1 src_ip, 1 dst_ip, 1 domain, 1 file_hash (duplicate source_ip omitted)

    types = {ioc.type for ioc in iocs}
    assert IOCType.IPV4.value in types
    assert IOCType.DOMAIN.value in types
    assert IOCType.SHA256.value in types


def test_private_ip_detection_and_filtering():
    """Verify RFC 1918 / loopback / link-local / testnet detection and query filtering."""
    assert is_ip_private_or_reserved("192.168.1.1") is True
    assert is_ip_private_or_reserved("10.0.4.15") is True
    assert is_ip_private_or_reserved("172.16.0.1") is True
    assert is_ip_private_or_reserved("127.0.0.1") is True
    assert is_ip_private_or_reserved("203.0.113.50") is True  # RFC 5737 TEST-NET-3
    assert is_ip_private_or_reserved("8.8.8.8") is False
    assert is_ip_private_or_reserved("93.184.216.34") is False

    records = [
        IOCRecord(type="ipv4", value="10.0.0.1", is_private=True),
        IOCRecord(type="ipv4", value="1.1.1.1", is_private=False),
        IOCRecord(type="domain", value="example.com", is_private=False),
    ]

    filtered = filter_queryable_iocs(records, allow_private=False)
    assert len(filtered) == 2
    assert all(r.value != "10.0.0.1" for r in filtered)

    # When private queries allowed
    allowed = filter_queryable_iocs(records, allow_private=True)
    assert len(allowed) == 3


def test_extract_iocs_from_alert_object():
    """Verify complete extraction across Alert metadata, raw_event, and threat_intel fields."""
    alert = Alert(
        title="Command and Control",
        description="Beaconing observed",
        metadata={
            "src_ip": "10.0.0.45",
            "network_context": {"dst_ip": "198.51.100.99"},
        },
        raw_event={"domain": "c2-node.net"},
    )
    iocs = extract_iocs_from_alert(alert)
    values = {ioc.value for ioc in iocs}
    assert "10.0.0.45" in values
    assert "198.51.100.99" in values
    assert "c2-node.net" in values


# ==============================================================================
# 2. LOCAL SQLITE IOC CACHE TESTS
# ==============================================================================

def test_cache_storage_and_lookup(temp_cache):
    """Verify storing and retrieving IOC intelligence in SQLite."""
    res = ThreatIntelResult(
        ioc="198.51.100.5",
        ioc_type="ipv4",
        verdict=ThreatVerdict.MALICIOUS,
        confidence=0.91,
        source="TEST_FEED",
        evidence=["Observed in automated port scan"],
        threat_actors=["ACTOR_TEST"],
        tags=["scan", "recon"],
        pulse_count=12,
    )
    temp_cache.store_ioc(res, ttl_seconds=3600)
    assert temp_cache.count() == 1

    retrieved = temp_cache.lookup_ioc("198.51.100.5")
    assert retrieved is not None
    assert retrieved.ioc == "198.51.100.5"
    assert retrieved.verdict == ThreatVerdict.MALICIOUS
    assert retrieved.confidence == 0.91
    assert "TEST_FEED" in retrieved.source
    assert retrieved.threat_actors == ["ACTOR_TEST"]
    assert retrieved.cached is True


def test_cache_expiry(temp_cache):
    """Verify expired records are ignored on lookup."""
    res = ThreatIntelResult(
        ioc="192.0.2.99",
        ioc_type="ipv4",
        verdict=ThreatVerdict.SUSPICIOUS,
        confidence=0.70,
        source="EXPIRY_TEST",
    )
    # Store with 0 second TTL (expired immediately)
    temp_cache.store_ioc(res, ttl_seconds=-1)
    retrieved = temp_cache.lookup_ioc("192.0.2.99")
    assert retrieved is None


def test_seed_demo_intelligence(temp_cache):
    """Verify pre-seeding of synthetic demo intelligence."""
    count = temp_cache.seed_demo_intelligence()
    assert count >= 5
    assert temp_cache.count() >= 5

    # Look up synthetic testnet IOC
    demo_ioc = temp_cache.lookup_ioc("203.0.113.50")
    assert demo_ioc is not None
    assert demo_ioc.verdict == ThreatVerdict.MALICIOUS
    assert "LOCAL_DEMO_INTELLIGENCE" in demo_ioc.source
    assert any("DEMO / SYNTHETIC" in ev for ev in demo_ioc.evidence)


# ==============================================================================
# 3. ALIENVAULT OTX INTEGRATION & RESILIENCE TESTS (MOCKED)
# ==============================================================================

def test_otx_disabled_by_default():
    """Verify OTX client returns UNAVAILABLE when disabled without network calls."""
    client = OTXClient(enabled=False)
    result = client.lookup("203.0.113.1")
    assert result.verdict == ThreatVerdict.UNAVAILABLE
    assert result.confidence == 0.0
    assert "OTX_ENABLED is False" in result.evidence[0]


def test_otx_missing_api_key():
    """Verify OTX client handles missing API key gracefully."""
    client = OTXClient(enabled=True, api_key=None)
    result = client.lookup("203.0.113.1")
    assert result.verdict == ThreatVerdict.UNAVAILABLE
    assert "OTX_API_KEY is not set" in result.evidence[0]


@patch("httpx.Client.get")
def test_otx_mocked_success_malicious(mock_get):
    """Verify parsing of valid 200 OK AlienVault OTX response with pulses."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "reputation": 85,
        "pulse_info": {
            "count": 6,
            "pulses": [
                {"name": "Cobalt Strike Infrastructure", "adversary": "APT29", "tags": ["c2", "cobalt"]},
                {"name": "Scanning Campaign", "tags": ["portscan"]},
            ],
        },
    }
    mock_get.return_value = mock_resp

    client = OTXClient(enabled=True, api_key="mock_key_xyz", timeout_seconds=2.0)
    result = client.lookup("198.51.100.20", ioc_type="ipv4")

    assert result.verdict == ThreatVerdict.MALICIOUS
    assert result.confidence >= 0.80
    assert result.source == "AlienVault_OTX"
    assert "APT29" in result.threat_actors
    assert "c2" in result.tags
    assert any("Cobalt Strike Infrastructure" in ev for ev in result.evidence)


@patch("httpx.Client.get")
def test_otx_mocked_timeout_resilience(mock_get):
    """Verify OTX handles network timeout gracefully without raising unhandled exceptions."""
    mock_get.side_effect = httpx.TimeoutException("Read timed out")

    client = OTXClient(enabled=True, api_key="mock_key", timeout_seconds=1.0)
    result = client.lookup("198.51.100.20", ioc_type="ipv4")

    assert result.verdict == ThreatVerdict.UNAVAILABLE
    assert result.confidence == 0.0
    assert any("timed out" in ev for ev in result.evidence)


@patch("httpx.Client.get")
def test_otx_mocked_404_not_found(mock_get):
    """Verify OTX 404 response maps to UNKNOWN."""
    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_get.return_value = mock_resp

    client = OTXClient(enabled=True, api_key="mock_key")
    result = client.lookup("198.51.100.99", ioc_type="ipv4")

    assert result.verdict == ThreatVerdict.UNKNOWN
    assert result.pulse_count == 0


# ==============================================================================
# 4. MITRE ATT&CK MAPPING TESTS
# ==============================================================================

def test_mitre_attack_mapping_known_categories():
    """Verify source-verified MITRE ATT&CK technique IDs and tactics."""
    # 1. PortScan
    recon_maps = map_attack_to_mitre("PortScan")
    assert len(recon_maps) >= 1
    assert recon_maps[0].technique_id == "T1046"
    assert recon_maps[0].technique_name == "Network Service Discovery"
    assert recon_maps[0].tactic_name == "Discovery"

    # 2. BruteForce
    bf_maps = map_attack_to_mitre("BruteForce")
    assert any(m.technique_id == "T1110" for m in bf_maps)
    assert any(m.tactic_name == "Credential Access" for m in bf_maps)

    # 3. DoS / DDoS
    dos_maps = map_attack_to_mitre("DoS_Hulk")
    assert any(m.technique_id == "T1498" for m in dos_maps)
    assert any(m.tactic_name == "Impact" for m in dos_maps)

    # 4. Web Attack
    web_maps = map_attack_to_mitre("Web_Attack_SQLi")
    assert any(m.technique_id == "T1190" for m in web_maps)
    assert any(m.tactic_name == "Initial Access" for m in web_maps)

    # 5. Botnet / C2
    bot_maps = map_attack_to_mitre("Botnet_Ares")
    assert any(m.technique_id == "T1071" for m in bot_maps)
    assert any(m.tactic_name == "Command and Control" for m in bot_maps)


def test_mitre_mapping_behavioral_anomaly_heuristics():
    """Verify heuristic MITRE mapping for behavioral anomalies based on flow features."""
    maps = map_attack_to_mitre(
        attack_type=None,
        verdict="unknown_anomaly",
        features={"syn_flag_count": 1, "rst_flag_count": 1, "flow_bytes_per_s": 50000},
    )
    assert len(maps) == 1
    assert maps[0].technique_id == "T1046"
    assert "Discovery" in maps[0].tactic_name


def test_mitre_mapping_unmapped_fallback():
    """Verify unmapped benign or unknown categories return empty list without error."""
    maps = map_attack_to_mitre(attack_type="Benign_Traffic", verdict="benign")
    assert len(maps) == 0


# ==============================================================================
# 5. SEVERITY ENGINE & BOUNDARIES TESTS
# ==============================================================================

def test_severity_calculation_known_attack_malicious_ioc():
    """Verify severity score calculation for known attack with malicious threat intel."""
    ti = [ThreatIntelResult(ioc="203.0.113.50", verdict=ThreatVerdict.MALICIOUS, source="LOCAL_DEMO")]
    mitre = map_attack_to_mitre("PortScan")

    calc = calculate_alert_severity(
        verdict="known_attack",
        detection_confidence=0.95,
        anomaly_score=0.70,
        threat_intel_results=ti,
        mitre_mappings=mitre,
    )
    # Base: 40 + Conf: 19 + Anom: 10.5 + TI: 25 + MITRE: 5 = ~99.5
    assert calc.score >= 90.0
    assert calc.level == AlertSeverity.CRITICAL
    assert "Score = Base" in calc.formula


def test_severity_calculation_benign():
    """Verify severity score calculation for normal flow."""
    calc = calculate_alert_severity(
        verdict="benign",
        detection_confidence=0.99,
        anomaly_score=0.05,
    )
    assert calc.score <= 24.0
    assert calc.level == AlertSeverity.LOW


def test_severity_clamping_boundaries():
    """Verify severity calculation clamps strictly within [0.0, 100.0]."""
    # Exaggerated high inputs
    calc_max = calculate_alert_severity(
        verdict="known_attack",
        detection_confidence=1.0,
        anomaly_score=1.0,
        threat_intel_results=[ThreatIntelResult(ioc="1.1.1.1", verdict=ThreatVerdict.MALICIOUS, source="test")],
        mitre_mappings=map_attack_to_mitre("DoS_DDoS"),
    )
    assert calc_max.score <= 100.0
    assert calc_max.level == AlertSeverity.CRITICAL

    # Low inputs
    calc_min = calculate_alert_severity(verdict="benign", detection_confidence=0.0, anomaly_score=0.0)
    assert calc_min.score >= 0.0
    assert calc_min.level == AlertSeverity.LOW


# ==============================================================================
# 6. ALERT ENRICHMENT END-TO-END & ID PRESERVATION
# ==============================================================================

def test_threat_intel_enricher_full_pipeline(temp_cache):
    """Verify ThreatIntelEnricher end-to-end enrichment on an Alert."""
    temp_cache.seed_demo_intelligence()
    enricher = ThreatIntelEnricher(cache=temp_cache)

    alert = Alert(
        id="alert-fixed-test-uuid",
        event_id="evt-fixed-test-001",
        title="Known Network Intrusion: PortScan",
        description="PortScan probe detected",
        metadata={
            "src_ip": "203.0.113.50",
            "dst_ip": "10.0.0.15",
            "verdict": "known_attack",
            "attack_type": "PortScan",
            "anomaly_score": 0.75,
        },
        confidence_score=0.95,
    )

    enriched = enricher.enrich(alert)

    # 1. Verification of preservation
    assert enriched.id == "alert-fixed-test-uuid"
    assert enriched.event_id == "evt-fixed-test-001"
    assert enriched.status == AlertStatus.ENRICHED

    # 2. Verification of Threat Intel enrichment
    assert enriched.threat_intel is not None
    assert enriched.threat_intel.source_ip == "203.0.113.50"
    assert enriched.threat_intel.reputation_score is not None
    assert enriched.threat_intel.reputation_score >= 90.0

    # 3. Verification of MITRE mapping
    assert len(enriched.mitre_attack) >= 1
    assert enriched.mitre_attack[0].technique_id == "T1046"

    # 4. Verification of Severity Score
    assert enriched.severity in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]
    assert "enrichment" in enriched.metadata
    assert enriched.metadata["enrichment"]["severity_score"] >= 75.0
    assert enriched.metadata["enrichment"]["enrichment_latency_ms"] >= 0.0


def test_enrichment_failure_resilience():
    """Verify that if an enricher encounters an error, the original alert is returned without dropping."""
    bad_enricher = ThreatIntelEnricher()
    # Mock extract_iocs to raise an exception
    with patch("aegis.intelligence.enrich.extract_iocs_from_alert", side_effect=RuntimeError("Test error")):
        alert = Alert(title="Test Alert", description="Test Description")
        enriched = bad_enricher.enrich(alert)
        assert enriched.id == alert.id
        assert enriched.metadata.get("enrichment_status") == "failed"
        assert "Test error" in enriched.metadata.get("enrichment_error", "")


# ==============================================================================
# 7. FASTAPI INTELLIGENCE ROUTE TESTS
# ==============================================================================

def test_intelligence_api_status_endpoint():
    """Test GET /api/v1/intelligence/status endpoint."""
    with TestClient(app) as client:
        response = client.get("/api/v1/intelligence/status")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "operational"
        assert "otx" in data
        assert "cache" in data
        assert "mitre_attack" in data
        assert data["policy"]["offline_ready"] is True


def test_intelligence_api_enrich_endpoint():
    """Test POST /api/v1/intelligence/enrich endpoint."""
    with TestClient(app) as client:
        payload = {
            "title": "Known Network Intrusion: PortScan",
            "description": "Port scan from testnet IP",
            "confidence_score": 0.90,
            "metadata": {"src_ip": "203.0.113.50", "attack_type": "PortScan", "verdict": "known_attack"},
        }
        response = client.post("/api/v1/intelligence/enrich", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ENRICHED"
        assert data["threat_intel"] is not None
        assert data["threat_intel"]["source_ip"] == "203.0.113.50"
        assert len(data["mitre_attack"]) >= 1
        assert data["mitre_attack"][0]["technique_id"] == "T1046"

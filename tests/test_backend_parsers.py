"""Tests for backend NormalizedSecurityEvent schema, parsers, replay dataset, and API."""

import json
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

from backend.config import PROJECT_ROOT
from backend.ingestion import IngestionPipeline
from backend.main import app
from backend.parsers import CICIDS2017Parser, MordorParser, UNSWNB15Parser
from backend.schemas.events import NormalizedSecurityEvent


@pytest.fixture
def client() -> TestClient:
    IngestionPipeline.get_instance().clear()
    return TestClient(app)


def test_normalized_security_event_schema_validation():
    ev = NormalizedSecurityEvent(
        event_id="evt-001",
        timestamp="2026-12-01T08:00:00Z",
        source_type="firewall",
        src_ip="185.220.101.42",
        dst_ip="10.10.1.10",
        host="web-dmz-01",
        user=None,
        process_name=None,
        action="ALERT",
        severity="HIGH",
        raw_signature="PortScan",
        mitre_tactic="Discovery",
        mitre_technique="t1046",
    )
    assert ev.source_type == "firewall"
    assert ev.severity == "HIGH"
    assert ev.mitre_technique == "T1046"
    assert ev.timestamp.tzinfo is not None

    with pytest.raises(Exception):
        NormalizedSecurityEvent(
            event_id="evt-bad",
            timestamp="2026-12-01T08:00:00Z",
            source_type="invalid_source",
            action="ALERT",
            severity="HIGH",
            raw_signature="Bad",
        )


def test_cicids2017_parser_determinism_and_real_csv():
    parser = CICIDS2017Parser()
    sample = {
        " Source IP": "185.220.101.42",
        " Destination IP": "10.10.1.10",
        " Destination Port": "80",
        " Flow Duration": "12345",
        " Timestamp": "07/07/2017 14:00:00",
        " Label": "PortScan",
    }
    e1 = parser.parse_record(sample, row_index=5)
    e2 = parser.parse_record(sample, row_index=5)
    assert e1 is not None and e2 is not None
    assert e1.model_dump() == e2.model_dump()
    assert e1.source_type == "firewall"
    assert e1.mitre_technique == "T1046"
    assert e1.mitre_tactic == "Discovery"

    dns_sample = dict(sample, **{" Destination Port": "53", " Label": "BENIGN"})
    e_dns = parser.parse_record(dns_sample, row_index=6)
    assert e_dns is not None and e_dns.source_type == "dns"

    real_csv = PROJECT_ROOT / "data" / "raw" / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
    if real_csv.exists():
        events = parser.parse_file(real_csv, limit=25)
        assert len(events) == 25
        assert all(isinstance(ev, NormalizedSecurityEvent) for ev in events)


def test_unsw_nb15_parser_determinism():
    parser = UNSWNB15Parser()
    raw_row = {
        "srcip": "175.45.176.1",
        "dstip": "149.171.126.10",
        "sport": "44444",
        "dsport": "53",
        "proto": "udp",
        "service": "dns",
        "stime": "1421927414",
        "dur": "0.12",
        "spkts": "2",
        "dpkts": "2",
        "sbytes": "146",
        "dbytes": "178",
        "attack_cat": "Exploits",
        "Label": "1",
    }
    e1 = parser.parse_record(raw_row, row_index=0)
    e2 = parser.parse_record(raw_row, row_index=0)
    assert e1 is not None and e2 is not None
    assert e1.event_id == e2.event_id
    assert e1.source_type == "dns"
    assert e1.severity == "CRITICAL"
    assert e1.mitre_technique == "T1190"


def test_mordor_parser_sysmon_and_auth(tmp_path: Path):
    records = [
        {
            "@timestamp": "2020-08-05T10:01:00Z",
            "EventID": 4625,
            "Channel": "Security",
            "Hostname": "dc-01",
            "TargetUserName": "svc_sql",
            "IpAddress": "10.10.1.10",
        },
        {
            "@timestamp": "2020-08-05T10:02:00Z",
            "EventID": 4769,
            "Channel": "Security",
            "Hostname": "dc-01",
            "TargetUserName": "svc_sql",
            "IpAddress": "10.10.1.10",
            "TicketEncryptionType": "0x17",
        },
        {
            "@timestamp": "2020-08-05T10:03:00Z",
            "EventID": 10,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Hostname": "web-dmz-01",
            "SourceImage": "C:\\Tools\\procdump.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "User": "svc_sql",
        },
        {
            "@timestamp": "2020-08-05T10:04:00Z",
            "EventID": 22,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Hostname": "app-srv-02",
            "Image": "C:\\Tools\\rclone.exe",
            "QueryName": "abcdef0123456789abcdef0123456789.exfil.darkrelay.example",
        },
    ]
    jsonl_file = tmp_path / "mordor_sample.jsonl"
    jsonl_file.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")

    parser = MordorParser()
    events = parser.parse_file(jsonl_file)
    assert len(events) == 4
    assert events[0].source_type == "auth" and events[0].mitre_technique == "T1110"
    assert events[1].source_type == "auth" and events[1].severity == "CRITICAL" and events[1].mitre_technique == "T1558.003"
    assert events[2].source_type == "endpoint" and events[2].mitre_technique == "T1003.001" and events[2].process_name == "procdump.exe"
    assert events[3].source_type == "dns" and events[3].mitre_technique == "T1048.003"


def test_replay_dataset_and_backend_api(client: TestClient):
    assert client.get("/health").status_code == 200

    load_res = client.post("/api/v1/replay/load", json={"clear_existing": True})
    assert load_res.status_code == 200
    body = load_res.json()
    assert body["events_ingested"] >= 5000
    assert set(body["by_source_type"].keys()) == {"firewall", "auth", "dns", "endpoint"}

    stats_res = client.get("/api/v1/events/stats")
    assert stats_res.status_code == 200
    assert stats_res.json()["total_events"] >= 5000

    auth_events = client.get("/api/v1/events", params={"source_type": "auth", "severity": "CRITICAL", "limit": 20})
    assert auth_events.status_code == 200
    assert len(auth_events.json()) >= 1

    # Retained subsystems wired cleanly
    assert client.get("/api/v1/mitre/catalog").status_code == 200
    mitre_map = client.post("/api/v1/mitre/map", json={"attack_type": "portscan"})
    assert mitre_map.status_code == 200 and mitre_map.json()[0]["technique_id"] == "T1046"
    assert client.get("/api/v1/soar/status").status_code == 200
    assert client.get("/api/v1/copilot/status").status_code == 200

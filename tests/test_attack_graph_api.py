"""Tests for causal attack-path reconstruction, SOAR bridge, and /api/* endpoints."""

import json
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
import pytest

from aegis.soar.state import SOARSandboxState
from backend.config import PROJECT_ROOT
from backend.core import AttackGraphBuilder, build_attack_graph, cluster_events
from backend.core.clustering import AlertCluster
from backend.ingestion import IngestionPipeline
from backend.main import app
from backend.routes.correlation import _STATE
from backend.schemas.events import NormalizedSecurityEvent


REPLAY_PATH = PROJECT_ROOT / "data" / "replay" / "multistage_attack_burst.jsonl"


def _load_replay_events():
    events = []
    with REPLAY_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(NormalizedSecurityEvent.model_validate(json.loads(line)))
    return events


@pytest.fixture
def clean_client() -> TestClient:
    IngestionPipeline.get_instance().clear()
    SOARSandboxState.get_instance().reset()
    with _STATE.lock:
        _STATE.clustering = None
        _STATE.graph = None
        _STATE.soar_summary = None
        _STATE.mitre_accuracy = None
        _STATE.attack_stage_recall = None
        _STATE.events_count = 0
        _STATE.total_runtime_ms = 0.0
    return TestClient(app)


def test_attack_graph_builder_dag_and_react_flow_format():
    events = _load_replay_events()
    clustering = cluster_events(events)
    builder = AttackGraphBuilder()
    nx_graph, result = builder.build(clustering.clusters)

    assert nx_graph.number_of_nodes() == result.stats.node_count > 0
    assert nx_graph.number_of_edges() == result.stats.edge_count > 0
    assert result.stats.is_dag is True
    assert result.stats.longest_path_length >= 5

    # React Flow node & edge shapes
    assert len(result.nodes) == result.stats.node_count
    assert len(result.edges) == result.stats.edge_count
    for node in result.nodes:
        assert "x" in node.position.model_dump() and "y" in node.position.model_dump()
        assert node.data["stage"] in range(1, 8)
    for edge in result.edges:
        assert edge.source != edge.target
        assert "pivot_entities" in edge.data and "time_delta_s" in edge.data

    # Timeline ordering
    timestamps = [t.timestamp for t in result.timeline]
    assert timestamps == sorted(timestamps)

    # Root cause summary captures key campaign entities and all 7 stages
    rc = result.root_cause_summary
    assert rc.kill_chain_stages_detected == [1, 2, 3, 4, 5, 6, 7]
    assert "185.220.101.42" in rc.attacker_ips
    assert "91.214.124.77" in rc.exfil_destinations
    assert {"web-dmz-01", "app-srv-02", "db-srv-01", "dc-01"}.issubset(set(rc.compromised_hosts))
    assert "svc_sql" in rc.compromised_users
    assert "Reconstructed multi-stage intrusion" in rc.narrative


def test_attack_graph_empty_clusters():
    res = build_attack_graph([])
    assert res.stats.node_count == 0
    assert res.stats.edge_count == 0
    assert res.stats.is_dag is True
    assert res.nodes == []
    assert res.edges == []


def test_end_to_end_api_ingest_graph_approve_and_metrics(clean_client: TestClient):
    # 1. POST /api/ingest (replay dataset)
    ingest_res = clean_client.post("/api/ingest", json={"replay": True, "trigger_soar": True})
    assert ingest_res.status_code == 200
    ingest_data = ingest_res.json()
    assert ingest_data["events_ingested"] == 5395
    assert ingest_data["compression_stats"]["compression_pct"] >= 90.0
    assert ingest_data["attack_stage_recall"]["stage_recall_pct"] == 100.0
    assert ingest_data["mitre_accuracy"]["accuracy_pct"] == 100.0
    assert ingest_data["soar_summary"]["total_chain_actions"] > 0

    # 2. GET /api/attack-graph (React Flow JSON + SOAR actions)
    graph_res = clean_client.get("/api/attack-graph")
    assert graph_res.status_code == 200
    graph_data = graph_res.json()
    assert set(["nodes", "edges", "timeline", "root_cause_summary", "playbook_actions"]).issubset(graph_data.keys())
    assert len(graph_data["nodes"]) > 0
    assert len(graph_data["edges"]) > 0
    assert graph_data["root_cause_summary"]["kill_chain_stages_detected"] == [1, 2, 3, 4, 5, 6, 7]

    actions = graph_data["playbook_actions"]
    pending_isolate = [a for a in actions if a["action_type"] == "ISOLATE_HOST" and a["status"] == "PENDING_APPROVAL"]
    pending_disable = [a for a in actions if a["action_type"] == "DISABLE_USER" and a["status"] == "PENDING_APPROVAL"]
    auto_blocks = [a for a in actions if a["action_type"] == "BLOCK_IP" and a["status"] == "SUCCESS"]
    assert len(pending_isolate) >= 1
    assert len(pending_disable) >= 1
    assert len(auto_blocks) >= 1

    # 3. POST /api/playbook/approve (approve host isolation)
    target_iso = pending_isolate[0]
    approve_res = clean_client.post(
        "/api/playbook/approve",
        json={"action_id": target_iso["action_id"], "approved_by": "lead_soc_analyst", "decision": "approve"},
    )
    assert approve_res.status_code == 200
    approved_body = approve_res.json()
    assert approved_body["status"] == "SUCCESS"
    assert approved_body["action"]["approved_by"] == "lead_soc_analyst"
    assert len(approved_body["sandbox_metrics"]["isolated_hosts"]) >= 1

    # 4. POST /api/playbook/approve (reject user disable)
    target_dis = pending_disable[0]
    reject_res = clean_client.post(
        "/api/playbook/approve",
        json={"action_id": target_dis["action_id"], "approved_by": "lead_soc_analyst", "decision": "reject", "reason": "Service account verified"},
    )
    assert reject_res.status_code == 200
    assert reject_res.json()["status"] == "REJECTED"

    # 5. GET /api/metrics
    metrics_res = clean_client.get("/api/metrics")
    assert metrics_res.status_code == 200
    m = metrics_res.json()
    assert m["alert_compression"]["compression_pct"] >= 90.0
    assert m["alert_compression"]["compression_ratio"] >= 10.0
    assert m["attack_stage_recall"]["stage_recall_pct"] == 100.0
    assert m["mitre_mapping_accuracy"]["accuracy_pct"] == 100.0
    assert m["correlation_runtime"]["total_correlation_runtime_ms"] > 0
    assert m["soar_containment"]["blocked_ips_count"] >= 1
    assert m["soar_containment"]["isolated_hosts_count"] >= 1


def _make_cluster(
    cid: str,
    first_seen: datetime,
    *,
    source_type: str = "firewall",
    signature: str = "Alert",
    tactic: str = "Discovery",
    technique: str = "T1046",
    src_ip: str | None = None,
    dst_ip: str | None = None,
    host: str | None = None,
    user: str | None = None,
    severity: str = "HIGH",
) -> AlertCluster:
    return AlertCluster(
        cluster_id=cid,
        first_seen=first_seen,
        last_seen=first_seen + timedelta(seconds=5),
        event_count=3,
        deduplicated_count=2,
        event_ids=[f"{cid}-e1"],
        source_types=[source_type],
        primary_source_type=source_type,
        raw_signature=signature,
        action="ALERT",
        severity=severity,
        mitre_tactic=tactic,
        mitre_technique=technique,
        src_ip=src_ip,
        dst_ip=dst_ip,
        host=host,
        user=user,
    )


def test_attack_graph_single_ip_nat_guard():
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    # 1. Corporate NAT / same-stage chatter: distinct hosts & users sharing ONLY src_ip
    nat_a = _make_cluster(
        "nat-a",
        t0,
        source_type="auth",
        signature="WinSecurity:4624 Successful Logon",
        tactic="Discovery",
        technique="T1087",
        src_ip="203.0.113.10",
        dst_ip="10.10.3.1",
        host="wks-a",
        user="alice",
    )
    nat_b = _make_cluster(
        "nat-b",
        t0 + timedelta(seconds=60),
        source_type="dns",
        signature="Sysmon:22 DNS Query",
        tactic="Discovery",
        technique="T1018",
        src_ip="203.0.113.10",
        dst_ip="10.10.3.2",
        host="wks-b",
        user="bob",
    )
    res_nat_src = build_attack_graph([nat_a, nat_b])
    assert res_nat_src.stats.node_count == 2
    assert res_nat_src.stats.edge_count == 0

    # 2. Shared server / DNS / DC IP (dst_ip only) across distinct hosts & users, even cross-stage
    srv_a = _make_cluster(
        "srv-a",
        t0,
        source_type="auth",
        signature="WinSecurity:4624 Successful Logon",
        tactic="Initial Access",
        technique="T1078",
        src_ip="10.10.1.5",
        dst_ip="10.10.3.5",
        host="wks-a",
        user="alice",
    )
    srv_b = _make_cluster(
        "srv-b",
        t0 + timedelta(seconds=45),
        source_type="dns",
        signature="Sysmon:22 C2 Beacon DNS Query",
        tactic="Command and Control",
        technique="T1071.004",
        src_ip="10.10.1.9",
        dst_ip="10.10.3.5",
        host="wks-b",
        user="bob",
    )
    res_nat_dst = build_attack_graph([srv_a, srv_b])
    assert res_nat_dst.stats.node_count == 2
    assert res_nat_dst.stats.edge_count == 0

    # 3. Noisy scanner / stale NAT: large time gap (> 1800s) sharing ONLY a single src_ip
    scan_a = _make_cluster(
        "scan-a",
        t0,
        source_type="firewall",
        signature="PortScan",
        tactic="Discovery",
        technique="T1046",
        src_ip="198.51.100.77",
        dst_ip="10.10.1.10",
        host="web-dmz-01",
    )
    scan_b = _make_cluster(
        "scan-b",
        t0 + timedelta(seconds=2400),
        source_type="firewall",
        signature="Web Attack - Sql Injection",
        tactic="Initial Access",
        technique="T1190",
        src_ip="198.51.100.77",
        dst_ip="10.10.1.20",
        host="app-srv-02",
    )
    res_stale = build_attack_graph([scan_a, scan_b])
    assert res_stale.stats.node_count == 2
    assert res_stale.stats.edge_count == 0

    # 4. Control: directional ip_hop (A.dst_ip == B.src_ip) is preserved even across hosts/users
    hop_a = _make_cluster(
        "hop-a",
        t0,
        source_type="firewall",
        signature="Web Attack - RCE Attempt",
        tactic="Initial Access",
        technique="T1190",
        src_ip="185.220.101.42",
        dst_ip="10.10.1.10",
        host="web-dmz-01",
        user="alice",
    )
    hop_b = _make_cluster(
        "hop-b",
        t0 + timedelta(seconds=2400),
        source_type="firewall",
        signature="East-West SMB Lateral Probe",
        tactic="Lateral Movement",
        technique="T1021.002",
        src_ip="10.10.1.10",
        dst_ip="10.10.2.25",
        host="app-srv-02",
        user="bob",
    )
    res_hop = build_attack_graph([hop_a, hop_b])
    assert res_hop.stats.node_count == 2
    assert res_hop.stats.edge_count == 1
    assert res_hop.edges[0].data["pivot_entities"] == ["ip_hop:10.10.1.10"]

    # 5. Control: same host + shared src_ip within general window is still linked
    same_host_b = _make_cluster(
        "same-host-b",
        t0 + timedelta(seconds=2400),
        source_type="endpoint",
        signature="Sysmon:1 w3wp.exe spawned powershell.exe -enc",
        tactic="Execution",
        technique="T1059.001",
        src_ip="185.220.101.42",
        dst_ip="10.10.1.99",
        host="web-dmz-01",
        user="iis_apppool",
    )
    res_host = build_attack_graph([hop_a, same_host_b])
    assert res_host.stats.node_count == 2
    assert res_host.stats.edge_count == 1

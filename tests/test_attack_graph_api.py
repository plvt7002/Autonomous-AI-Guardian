"""Tests for causal attack-path reconstruction, SOAR bridge, and /api/* endpoints."""

import json
from fastapi.testclient import TestClient
import pytest

from aegis.soar.state import SOARSandboxState
from backend.config import PROJECT_ROOT
from backend.core import AttackGraphBuilder, build_attack_graph, cluster_events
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

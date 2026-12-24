"""Unit and integration tests for alert clustering and MITRE ATT&CK kill-chain mapping."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from typing import Any, Dict, List

import pytest

from aegis.intelligence.attack_mapping import (
    KILL_CHAIN_STAGE_NAMES,
    KILL_CHAIN_STAGE_ORDER,
    MITRE_ATTACK_CATALOG,
    convert_to_alert_mitre_mappings,
    get_kill_chain_stage,
    map_attack_to_mitre,
    map_event_to_mitre,
)
from aegis.intelligence.schemas import MitreTechniqueMapping
from backend.core import (
    AlertCluster as ReexportedAlertCluster,
    AlertClusterer as ReexportedAlertClusterer,
    ClusteringResult as ReexportedClusteringResult,
    CompressionStats as ReexportedCompressionStats,
    cluster_events as reexported_cluster_events,
)
from backend.core.clustering import (
    AlertCluster,
    AlertClusterer,
    ClusteringResult,
    CompressionStats,
    cluster_events,
)
from backend.schemas.events import NormalizedSecurityEvent


REPO_ROOT = Path(__file__).resolve().parent.parent
REPLAY_JSONL_PATH = REPO_ROOT / "data" / "replay" / "multistage_attack_burst.jsonl"
GROUND_TRUTH_PATH = REPO_ROOT / "data" / "replay" / "multistage_attack_ground_truth.json"

BASE_TIME = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)


def _load_replay_events() -> List[NormalizedSecurityEvent]:
    events: List[NormalizedSecurityEvent] = []
    with REPLAY_JSONL_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(NormalizedSecurityEvent.model_validate(json.loads(line)))
    return events


def _load_ground_truth() -> Dict[str, Any]:
    with GROUND_TRUTH_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _make_event(
    event_id: str,
    offset_seconds: float = 0.0,
    source_type: str = "firewall",
    src_ip: str = "10.0.0.10",
    dst_ip: str = "10.0.0.20",
    host: str = "web-dmz-01",
    user: str = "alice",
    process_name: str | None = None,
    action: str = "ALERT",
    severity: str = "HIGH",
    raw_signature: str = "PortScan",
    mitre_tactic: str | None = None,
    mitre_technique: str | None = None,
    metadata: Dict[str, Any] | None = None,
) -> NormalizedSecurityEvent:
    return NormalizedSecurityEvent(
        event_id=event_id,
        timestamp=BASE_TIME + timedelta(seconds=offset_seconds),
        source_type=source_type,
        src_ip=src_ip,
        dst_ip=dst_ip,
        host=host,
        user=user,
        process_name=process_name,
        action=action,
        severity=severity,
        raw_signature=raw_signature,
        mitre_tactic=mitre_tactic,
        mitre_technique=mitre_technique,
        metadata=metadata or {},
    )


@pytest.fixture(scope="module")
def replay_events() -> List[NormalizedSecurityEvent]:
    return _load_replay_events()


@pytest.fixture(scope="module")
def ground_truth() -> Dict[str, Any]:
    return _load_ground_truth()


@pytest.fixture(scope="module")
def replay_result(replay_events: List[NormalizedSecurityEvent]) -> ClusteringResult:
    return cluster_events(replay_events, window_seconds=300, entity_window_seconds=900)


# ==============================================================================
# 1. CLUSTERING EXPORTS & REPLAY INTEGRATION TESTS
# ==============================================================================


def test_core_package_reexports():
    """Verify backend.core re-exports all required clustering classes and functions."""
    assert ReexportedAlertCluster is AlertCluster
    assert ReexportedAlertClusterer is AlertClusterer
    assert ReexportedClusteringResult is ClusteringResult
    assert ReexportedCompressionStats is CompressionStats
    assert reexported_cluster_events is cluster_events


def test_replay_compression_metrics(replay_events: List[NormalizedSecurityEvent], replay_result: ClusteringResult):
    """Verify replay clustering meets compression, ratio, and structural invariants."""
    assert isinstance(replay_result, ClusteringResult)
    stats = replay_result.stats
    assert isinstance(stats, CompressionStats)

    assert stats.raw_event_count == len(replay_events)
    assert stats.raw_event_count >= 5000
    assert stats.cluster_count == len(replay_result.clusters)
    assert stats.cluster_count > 0
    assert stats.compression_pct >= 90.0
    assert stats.compression_ratio >= 10.0
    assert stats.deduplicated_event_count <= stats.raw_event_count
    assert stats.cluster_count <= stats.deduplicated_event_count
    assert stats.noise_clusters + stats.signal_clusters == stats.cluster_count
    assert stats.window_seconds == 300
    assert stats.runtime_ms >= 0.0
    assert stats.by_severity
    assert stats.by_source_type


def test_replay_no_events_dropped(replay_events: List[NormalizedSecurityEvent], replay_result: ClusteringResult):
    """Verify every raw event ID is preserved exactly once across resulting clusters."""
    stats = replay_result.stats
    assert sum(c.event_count for c in replay_result.clusters) == stats.raw_event_count
    assert sum(c.deduplicated_count for c in replay_result.clusters) == stats.deduplicated_event_count

    all_cluster_event_ids: List[str] = []
    for cluster in replay_result.clusters:
        assert isinstance(cluster, AlertCluster)
        assert len(cluster.event_ids) == cluster.event_count
        assert cluster.first_seen <= cluster.last_seen
        all_cluster_event_ids.extend(cluster.event_ids)

    raw_ids = {e.event_id for e in replay_events}
    assert len(all_cluster_event_ids) == len(raw_ids)
    assert set(all_cluster_event_ids) == raw_ids


def test_replay_all_source_types_present(replay_result: ClusteringResult):
    """Verify all 4 heterogeneous source types appear across clustered output."""
    expected_sources = {"firewall", "auth", "dns", "endpoint"}
    seen_sources = set()
    for cluster in replay_result.clusters:
        seen_sources.update(cluster.source_types)
        assert cluster.primary_source_type in cluster.source_types

    assert expected_sources.issubset(seen_sources)
    assert expected_sources.issubset(set(replay_result.stats.by_source_type.keys()))


def test_replay_all_seven_campaign_stages_preserved(
    replay_events: List[NormalizedSecurityEvent],
    ground_truth: Dict[str, Any],
    replay_result: ClusteringResult,
):
    """Verify every ground-truth campaign stage remains represented in clustered output."""
    campaign_ids = set(ground_truth["campaign_event_ids"])
    expected_stage_counts: Dict[str, int] = defaultdict(int)
    event_to_stage: Dict[str, str] = {}

    for ev in replay_events:
        if ev.event_id in campaign_ids:
            stage = ev.metadata.get("ground_truth_stage")
            assert stage is not None, f"Missing ground_truth_stage on campaign event {ev.event_id}"
            expected_stage_counts[stage] += 1
            event_to_stage[ev.event_id] = stage

    assert len(expected_stage_counts) == 7

    represented_stages = set()
    recovered_campaign_ids = set()
    for cluster in replay_result.clusters:
        for eid in cluster.event_ids:
            if eid in event_to_stage:
                represented_stages.add(event_to_stage[eid])
                recovered_campaign_ids.add(eid)

    assert represented_stages == set(expected_stage_counts.keys())
    assert len(represented_stages) == 7
    assert recovered_campaign_ids == campaign_ids

    # Campaign events should also appear in at least one non-noise (signal) cluster per stage.
    signal_stages = set()
    for cluster in replay_result.clusters:
        if not cluster.is_noise_cluster:
            for eid in cluster.event_ids:
                if eid in event_to_stage:
                    signal_stages.add(event_to_stage[eid])
    assert signal_stages == set(expected_stage_counts.keys())


def test_replay_clustering_determinism(replay_events: List[NormalizedSecurityEvent]):
    """Verify two independent clustering runs yield identical cluster IDs and stats."""
    res1 = AlertClusterer(window_seconds=300, entity_window_seconds=900).cluster(replay_events)
    res2 = AlertClusterer(window_seconds=300, entity_window_seconds=900).cluster(replay_events)

    assert [c.cluster_id for c in res1.clusters] == [c.cluster_id for c in res2.clusters]
    assert [c.event_ids for c in res1.clusters] == [c.event_ids for c in res2.clusters]

    stats1 = res1.stats.model_dump(exclude={"runtime_ms"})
    stats2 = res2.stats.model_dump(exclude={"runtime_ms"})
    assert stats1 == stats2


# ==============================================================================
# 2. CLUSTERING EDGE CASES & UNIT TESTS
# ==============================================================================


def test_clustering_empty_input():
    """Verify empty input returns zeroed stats and no clusters without division errors."""
    result = cluster_events([])
    assert result.clusters == []
    assert result.stats.raw_event_count == 0
    assert result.stats.deduplicated_event_count == 0
    assert result.stats.cluster_count == 0
    assert result.stats.compression_pct == 0.0
    assert result.stats.compression_ratio == 0.0
    assert result.stats.dedup_reduction_pct == 0.0
    assert result.stats.noise_clusters == 0
    assert result.stats.signal_clusters == 0
    assert result.stats.by_source_type == {}
    assert result.stats.by_severity == {}


def test_clustering_single_event():
    """Verify single event produces a single self-contained cluster."""
    ev = _make_event(
        "evt-single-1",
        offset_seconds=10,
        source_type="endpoint",
        raw_signature="Sysmon:10 ProcessAccess (LSASS)",
        action="PROCESS_ACCESS",
        severity="CRITICAL",
        process_name="procdump.exe",
        mitre_tactic="Credential Access",
        mitre_technique="T1003.001",
    )
    result = cluster_events([ev])
    assert len(result.clusters) == 1
    assert result.stats.raw_event_count == 1
    assert result.stats.deduplicated_event_count == 1
    assert result.stats.cluster_count == 1

    c = result.clusters[0]
    assert c.event_count == 1
    assert c.deduplicated_count == 1
    assert c.event_ids == ["evt-single-1"]
    assert c.first_seen == c.last_seen == ev.timestamp
    assert c.severity == "CRITICAL"
    assert c.mitre_tactic == "Credential Access"
    assert c.mitre_technique == "T1003.001"
    assert c.primary_source_type == "endpoint"
    assert c.is_noise_cluster is False


def test_clustering_out_of_order_timestamps_deterministic():
    """Verify shuffled input order produces identical clusters and ordered timestamps."""
    events = [
        _make_event("evt-1", offset_seconds=0, raw_signature="Web Attack - RCE Attempt", severity="HIGH", mitre_tactic="Initial Access", mitre_technique="T1190"),
        _make_event("evt-2", offset_seconds=60, raw_signature="Web Attack - RCE Attempt", severity="HIGH", mitre_tactic="Initial Access", mitre_technique="T1190"),
        _make_event("evt-3", offset_seconds=120, raw_signature="Web Attack - RCE Attempt", severity="CRITICAL", mitre_tactic="Initial Access", mitre_technique="T1190"),
        _make_event("evt-4", offset_seconds=30, source_type="dns", raw_signature="Sysmon:22 DNS Query", action="DNS_QUERY", severity="LOW"),
        _make_event("evt-5", offset_seconds=90, source_type="dns", raw_signature="Sysmon:22 DNS Query", action="DNS_QUERY", severity="LOW"),
    ]
    shuffled = list(events)
    random.Random(42).shuffle(shuffled)

    res_ordered = cluster_events(events)
    res_shuffled = cluster_events(shuffled)

    assert [c.cluster_id for c in res_ordered.clusters] == [c.cluster_id for c in res_shuffled.clusters]
    assert [c.event_ids for c in res_ordered.clusters] == [c.event_ids for c in res_shuffled.clusters]
    for c in res_shuffled.clusters:
        assert c.first_seen <= c.last_seen


def test_clustering_sliding_window_boundary_merge_and_split():
    """Verify events merge within windows and split outside entity_window_seconds."""
    e1 = _make_event("evt-a", offset_seconds=0, raw_signature="Web Attack - Sql Injection", severity="HIGH", mitre_tactic="Initial Access", mitre_technique="T1190")
    # Within dedup window (300s) -> same bucket
    e2 = _make_event("evt-b", offset_seconds=120, raw_signature="Web Attack - Sql Injection", severity="HIGH", mitre_tactic="Initial Access", mitre_technique="T1190")
    # Beyond dedup window (300s) but within entity window (900s) -> new bucket, merged into same cluster
    e3 = _make_event("evt-c", offset_seconds=500, raw_signature="Web Attack - Sql Injection", severity="CRITICAL", mitre_tactic="Initial Access", mitre_technique="T1190")
    # Beyond entity window (900s after previous) -> separate cluster
    e4 = _make_event("evt-d", offset_seconds=2000, raw_signature="Web Attack - Sql Injection", severity="HIGH", mitre_tactic="Initial Access", mitre_technique="T1190")

    result = AlertClusterer(window_seconds=300, entity_window_seconds=900).cluster([e1, e2, e3, e4])
    assert result.stats.raw_event_count == 4
    assert result.stats.deduplicated_event_count == 3
    assert result.stats.cluster_count == 2

    clusters_by_start = sorted(result.clusters, key=lambda c: c.first_seen)
    first, second = clusters_by_start
    assert first.event_count == 3
    assert first.deduplicated_count == 2
    assert first.severity == "CRITICAL"
    assert set(first.event_ids) == {"evt-a", "evt-b", "evt-c"}

    assert second.event_count == 1
    assert second.deduplicated_count == 1
    assert second.event_ids == ["evt-d"]


def test_clustering_severity_elevation_and_mitre_preservation():
    """Verify dedup/clustering elevates severity to max seen and retains non-null MITRE fields."""
    e1 = _make_event("evt-m1", offset_seconds=0, severity="MEDIUM", mitre_tactic=None, mitre_technique=None, raw_signature="Web Attack - RCE Attempt")
    e2 = _make_event("evt-m2", offset_seconds=10, severity="CRITICAL", mitre_tactic="Initial Access", mitre_technique="T1190", raw_signature="Web Attack - RCE Attempt")
    e3 = _make_event("evt-m3", offset_seconds=20, severity="HIGH", mitre_tactic=None, mitre_technique=None, raw_signature="Web Attack - RCE Attempt")

    result = cluster_events([e1, e2, e3])
    assert result.stats.raw_event_count == 3
    assert any(c.severity == "CRITICAL" and c.mitre_technique == "T1190" and c.mitre_tactic == "Initial Access" for c in result.clusters)


def test_clustering_noise_vs_signal_flagging():
    """Verify unrelated routine/LOW/BENIGN events are flagged as noise while attack events are signal."""
    noise_events = [
        _make_event("evt-n1", offset_seconds=0, source_type="firewall", src_ip="10.1.0.1", dst_ip="10.1.0.99", host="wks-clean-1", user="bob", raw_signature="BENIGN", action="ALLOW", severity="LOW"),
        _make_event("evt-n2", offset_seconds=30, source_type="firewall", src_ip="10.1.0.2", dst_ip="10.1.0.99", host="wks-clean-2", user="carol", raw_signature="BENIGN", action="ALLOW", severity="LOW"),
        _make_event("evt-n3", offset_seconds=60, source_type="auth", src_ip="10.1.0.3", dst_ip="10.1.0.99", host="wks-clean-3", user="dave", raw_signature="WinSecurity:4624 Successful Logon", action="LOGON_SUCCESS", severity="LOW"),
        _make_event("evt-n4", offset_seconds=90, source_type="endpoint", src_ip="10.1.0.4", dst_ip="10.1.0.99", host="wks-clean-4", user="eve", raw_signature="Sysmon:1 Routine Process svchost.exe", action="PROCESS_CREATE", severity="LOW", process_name="svchost.exe"),
    ]
    signal_events = [
        _make_event("evt-s1", offset_seconds=0, source_type="auth", src_ip="10.2.0.5", dst_ip="10.0.0.20", host="dc-01", user="svc_sql", raw_signature="WinSecurity:4769 Kerberoasting (RC4 0x17)", action="KERBEROS_TGS", severity="CRITICAL", mitre_tactic="Credential Access", mitre_technique="T1558.003"),
        _make_event("evt-s2", offset_seconds=10, source_type="endpoint", src_ip="10.2.0.5", dst_ip="10.0.0.20", host="db-srv-01", user="domain_admin_backup", raw_signature="Sysmon:1 rclone cloud archive exfiltration", action="PROCESS_CREATE", severity="CRITICAL", process_name="rclone.exe", mitre_tactic="Exfiltration", mitre_technique="T1567"),
    ]

    result = cluster_events(noise_events + signal_events)
    noise_clusters = [c for c in result.clusters if c.is_noise_cluster]
    signal_clusters = [c for c in result.clusters if not c.is_noise_cluster]

    assert result.stats.noise_clusters == len(noise_clusters)
    assert result.stats.signal_clusters == len(signal_clusters)
    assert len(noise_clusters) >= 1
    assert len(signal_clusters) == 2

    noise_ids = {eid for c in noise_clusters for eid in c.event_ids}
    signal_ids = {eid for c in signal_clusters for eid in c.event_ids}
    assert {"evt-n1", "evt-n2", "evt-n3", "evt-n4"} == noise_ids
    assert {"evt-s1", "evt-s2"} == signal_ids


def test_clustering_preserves_entity_linked_low_events():
    """LOW-severity non-benign events sharing an entity with an elevated alert must not be suppressed."""
    events = [
        _make_event("evt-low-linked", offset_seconds=60, source_type="auth", src_ip="10.9.9.9", dst_ip="10.0.0.5", host="app-srv-01", user="svc_web", raw_signature="WinSecurity:4625 Failed Logon", action="LOGON_FAILED", severity="LOW"),
        _make_event("evt-low-unlinked", offset_seconds=60, source_type="auth", src_ip="10.8.8.8", dst_ip="10.8.8.9", host="wks-idle-01", user="alice", raw_signature="WinSecurity:4625 Failed Logon", action="LOGON_FAILED", severity="LOW"),
        _make_event("evt-high", offset_seconds=120, source_type="endpoint", src_ip="10.9.9.9", dst_ip="10.0.0.5", host="app-srv-01", user="svc_web", raw_signature="Sysmon:10 ProcessAccess (LSASS)", action="PROCESS_ACCESS", severity="CRITICAL", mitre_tactic="Credential Access", mitre_technique="T1003.001"),
    ]
    result = cluster_events(events)
    signal_ids = {eid for c in result.clusters if not c.is_noise_cluster for eid in c.event_ids}
    noise_ids = {eid for c in result.clusters if c.is_noise_cluster for eid in c.event_ids}
    assert "evt-low-linked" in signal_ids
    assert "evt-high" in signal_ids
    assert "evt-low-unlinked" in noise_ids


def test_clustering_signal_distinct_entities_preserved():
    """Verify high-severity attacks on different entities remain in distinct clusters."""
    e1 = _make_event("evt-e1", offset_seconds=0, source_type="endpoint", src_ip="10.0.1.1", host="app-srv-02", user="iis_apppool", raw_signature="Sysmon:10 ProcessAccess (LSASS)", action="PROCESS_ACCESS", severity="CRITICAL", process_name="procdump.exe", mitre_tactic="Credential Access", mitre_technique="T1003.001")
    e2 = _make_event("evt-e2", offset_seconds=10, source_type="endpoint", src_ip="10.0.1.2", host="db-srv-01", user="svc_sql", raw_signature="Sysmon:10 ProcessAccess (LSASS)", action="PROCESS_ACCESS", severity="CRITICAL", process_name="procdump.exe", mitre_tactic="Credential Access", mitre_technique="T1003.001")

    result = cluster_events([e1, e2])
    assert result.stats.cluster_count == 2
    assert result.stats.signal_clusters == 2


# ==============================================================================
# 3. MITRE ATT&CK MULTI-SOURCE MAPPING & KILL-CHAIN ORDER TESTS
# ==============================================================================


@pytest.mark.parametrize(
    ("source_type", "raw_signature", "action", "process_name", "metadata", "expected_tid", "expected_stage"),
    [
        # Firewall
        ("firewall", "PortScan", "ALERT", None, {"dst_port": 22}, "T1046", 1),
        ("firewall", "Web Attack - Sql Injection", "ALERT", None, {"dst_port": 443}, "T1190", 2),
        ("firewall", "Web Attack - RCE Attempt", "ALERT", None, {"dst_port": 443}, "T1190", 2),
        ("firewall", "Bot C2 Beaconing", "ALLOW", None, {"dst_port": 443}, "T1071.001", 3),
        ("firewall", "East-West SMB Lateral Probe", "ALLOW", None, {"dst_port": 445}, "T1021.002", 5),
        ("firewall", "Exfiltration Over Protocol Tunneling", "ALERT", None, {"dst_port": 443}, "T1572", 7),
        ("firewall", "DDoS SYN Flood", "DENY", None, {"dst_port": 80}, "T1498", 7),
        # Auth
        ("auth", "WinSecurity:4625 Password Spray / Brute Force", "LOGON_FAILED", None, {"windows_event_id": 4625, "logon_type": 3}, "T1110", 4),
        ("auth", "WinSecurity:4769 Kerberoasting (RC4 0x17)", "KERBEROS_TGS", None, {"windows_event_id": 4769, "ticket_encryption_type": "0x17"}, "T1558.003", 4),
        ("auth", "WinSecurity:4624 RDP Logon", "LOGON_SUCCESS", None, {"windows_event_id": 4624, "logon_type": 10}, "T1021.001", 5),
        ("auth", "WinSecurity:4624 Network Logon", "LOGON_SUCCESS", None, {"windows_event_id": 4624, "logon_type": 3}, "T1021.002", 5),
        ("auth", "WinSecurity:4648 Explicit Credentials Logon", "EXPLICIT_CREDS", None, {"windows_event_id": 4648}, "T1078", 5),
        # DNS
        ("dns", "External DNS Zone Recon", "DNS_QUERY", None, {"query_name": "srv-0.corp.example"}, "T1046", 1),
        ("dns", "Sysmon:22 C2 Beacon DNS Query", "DNS_QUERY", "powershell.exe", {"query_name": "c2-sync.darkrelay.example", "windows_event_id": 22}, "T1071.004", 3),
        ("dns", "Sysmon:22 DNS Query (High-Entropy/Long)", "DNS_QUERY", "rclone.exe", {"query_name": "80a4df5a51c9bc701e7ea419.exfil.darkrelay.example", "windows_event_id": 22}, "T1048.003", 7),
        # Endpoint
        ("endpoint", "Sysmon:1 Account Discovery", "PROCESS_CREATE", "whoami.exe", {}, "T1033", 1),
        ("endpoint", "Sysmon:1 Domain Trust Discovery", "PROCESS_CREATE", "nltest.exe", {}, "T1482", 1),
        ("endpoint", "Sysmon:1 Active Directory Enumeration", "PROCESS_CREATE", "bloodhound.exe", {}, "T1087.002", 1),
        ("endpoint", "Sysmon:1 w3wp.exe spawned powershell.exe -enc", "PROCESS_CREATE", "powershell.exe", {"windows_event_id": 1}, "T1059.001", 2),
        ("endpoint", "Sysmon:10 ProcessAccess (LSASS)", "PROCESS_ACCESS", "procdump.exe", {"windows_event_id": 10}, "T1003.001", 4),
        ("endpoint", "Sysmon:10 Credential Dumping", "PROCESS_ACCESS", "mimikatz.exe", {"windows_event_id": 10}, "T1003.001", 4),
        ("endpoint", "Sysmon:1 Remote Execution Tool", "PROCESS_CREATE", "psexec.exe", {"windows_event_id": 1}, "T1570", 5),
        ("endpoint", "Sysmon:1 Remote WMI Execution", "PROCESS_CREATE", "wmic.exe", {"windows_event_id": 1}, "T1047", 5),
        ("endpoint", "WinSecurity:4698 Scheduled Task Created", "TASK_CREATE", "schtasks.exe", {"windows_event_id": 4698}, "T1053.005", 6),
        ("endpoint", "WinSecurity:4697 Service Installed", "PROCESS_CREATE", "services.exe", {"windows_event_id": 4697}, "T1543.003", 6),
        ("endpoint", "Sysmon:1 rclone cloud archive exfiltration", "PROCESS_CREATE", "rclone.exe", {}, "T1567", 7),
    ],
)
def test_map_event_to_mitre_all_sources(
    source_type: str,
    raw_signature: str,
    action: str,
    process_name: str | None,
    metadata: Dict[str, Any],
    expected_tid: str,
    expected_stage: int,
):
    """Verify map_event_to_mitre maps firewall, auth, dns, and endpoint events accurately."""
    mappings = map_event_to_mitre(
        source_type=source_type,
        raw_signature=raw_signature,
        action=action,
        process_name=process_name,
        metadata=metadata,
    )
    assert len(mappings) >= 1
    assert all(isinstance(m, MitreTechniqueMapping) for m in mappings)
    assert all(isinstance(m.kill_chain_stage, int) and 1 <= m.kill_chain_stage <= 7 for m in mappings)

    matched = [m for m in mappings if m.technique_id == expected_tid]
    assert matched, f"Expected {expected_tid} in {[m.technique_id for m in mappings]}"
    assert matched[0].kill_chain_stage == expected_stage


def test_map_event_to_mitre_ingress_tool_transfer():
    """Verify certutil download maps to T1105 with valid kill_chain_stage in 1..7."""
    mappings = map_event_to_mitre(
        source_type="endpoint",
        raw_signature="Sysmon:1 certutil.exe URLCache download",
        action="PROCESS_CREATE",
        process_name="certutil.exe",
        metadata={"windows_event_id": 1},
    )
    assert any(m.technique_id == "T1105" for m in mappings)
    assert all(isinstance(m.kill_chain_stage, int) and 1 <= m.kill_chain_stage <= 7 for m in mappings)


def test_kill_chain_stage_monotonic_order():
    """Verify strictly monotonic kill-chain stage order across all 7 attack phases."""
    ordered_events = [
        ("firewall", "PortScan", "ALERT", None, {}),  # 1: Discovery
        ("endpoint", "Sysmon:1 powershell.exe -enc", "PROCESS_CREATE", "powershell.exe", {}),  # 2: Initial Access / Execution
        ("dns", "Sysmon:22 C2 Beacon DNS Query", "DNS_QUERY", "powershell.exe", {}),  # 3: C2
        ("auth", "WinSecurity:4769 Kerberoasting (RC4 0x17)", "KERBEROS_TGS", None, {"windows_event_id": 4769, "ticket_encryption_type": "0x17"}),  # 4: Credential Access
        ("endpoint", "Sysmon:1 Remote Execution Tool", "PROCESS_CREATE", "psexec.exe", {}),  # 5: Lateral Movement
        ("endpoint", "WinSecurity:4698 Scheduled Task Created", "TASK_CREATE", "schtasks.exe", {"windows_event_id": 4698}),  # 6: Persistence
        ("endpoint", "Sysmon:1 rclone cloud archive exfiltration", "PROCESS_CREATE", "rclone.exe", {}),  # 7: Exfiltration
    ]

    stages = []
    for source_type, sig, action, proc, meta in ordered_events:
        mappings = map_event_to_mitre(
            source_type=source_type,
            raw_signature=sig,
            action=action,
            process_name=proc,
            metadata=meta,
        )
        assert mappings
        stage = mappings[0].kill_chain_stage
        assert isinstance(stage, int) and 1 <= stage <= 7
        stages.append(stage)

    assert stages == [1, 2, 3, 4, 5, 6, 7]
    assert all(stages[i] < stages[i + 1] for i in range(len(stages) - 1))


def test_get_kill_chain_stage_ids_names_and_none():
    """Verify get_kill_chain_stage handles tactic IDs, tactic names, casing, and None."""
    assert set(KILL_CHAIN_STAGE_NAMES.keys()) == {1, 2, 3, 4, 5, 6, 7}
    assert isinstance(KILL_CHAIN_STAGE_ORDER, dict) and KILL_CHAIN_STAGE_ORDER

    id_expectations = {
        "TA0043": 1,  # Reconnaissance
        "TA0007": 1,  # Discovery
        "TA0001": 2,  # Initial Access
        "TA0002": 2,  # Execution
        "TA0011": 3,  # Command and Control
        "TA0006": 4,  # Credential Access
        "TA0008": 5,  # Lateral Movement
        "TA0003": 6,  # Persistence
        "TA0004": 6,  # Privilege Escalation
        "TA0005": 6,  # Defense Evasion
        "TA0009": 7,  # Collection
        "TA0010": 7,  # Exfiltration
        "TA0040": 7,  # Impact
    }
    for tactic_id, expected in id_expectations.items():
        assert get_kill_chain_stage(tactic_id) == expected

    name_expectations = {
        "Discovery": 1,
        "discovery": 1,
        "Initial Access": 2,
        "Execution": 2,
        "Command and Control": 3,
        "Credential Access": 4,
        "Lateral Movement": 5,
        "Persistence": 6,
        "Exfiltration": 7,
        "Impact": 7,
    }
    for tactic_name, expected in name_expectations.items():
        assert get_kill_chain_stage(tactic_name) == expected

    assert get_kill_chain_stage(None) is None
    assert get_kill_chain_stage("") is None
    assert get_kill_chain_stage("NonExistentTactic") is None


@pytest.mark.parametrize(
    ("source_type", "raw_signature", "action", "process_name", "metadata"),
    [
        ("firewall", "BENIGN", "ALLOW", None, {"dst_port": 443}),
        ("auth", "WinSecurity:4624 Successful Logon", "LOGON_SUCCESS", None, {"windows_event_id": 4624, "logon_type": 2}),
        ("dns", "Sysmon:22 DNS Query", "DNS_QUERY", None, {"query_name": "www.example.com"}),
        ("endpoint", "Sysmon:1 Routine Process svchost.exe", "PROCESS_CREATE", "svchost.exe", {"windows_event_id": 1}),
        ("endpoint", "Sysmon:1 Routine Process conhost.exe", "PROCESS_CREATE", "conhost.exe", {"windows_event_id": 1}),
    ],
)
def test_map_event_to_mitre_benign_returns_empty(
    source_type: str,
    raw_signature: str,
    action: str,
    process_name: str | None,
    metadata: Dict[str, Any],
):
    """Verify benign/normal events across all sources return an empty mapping list."""
    assert (
        map_event_to_mitre(
            source_type=source_type,
            raw_signature=raw_signature,
            action=action,
            process_name=process_name,
            metadata=metadata,
        )
        == []
    )


def test_map_attack_to_mitre_backwards_compatibility():
    """Verify legacy map_attack_to_mitre stays compatible and populates kill_chain_stage."""
    cases = [
        ("PortScan", "T1046", "Discovery", 1),
        ("Web_Attack_SQLi", "T1190", "Initial Access", 2),
        ("Botnet_Ares", "T1071", "Command and Control", 3),
        ("BruteForce", "T1110", "Credential Access", 4),
        ("DoS_Hulk", "T1498", "Impact", 7),
    ]
    for attack_type, expected_tid, expected_tactic, expected_stage in cases:
        mappings = map_attack_to_mitre(attack_type)
        assert mappings
        assert any(
            m.technique_id == expected_tid
            and m.tactic_name == expected_tactic
            and m.kill_chain_stage == expected_stage
            for m in mappings
        )

        converted = convert_to_alert_mitre_mappings(mappings)
        assert len(converted) == len(mappings)
        assert converted[0].technique_id == mappings[0].technique_id

    # Benign fallback unchanged
    assert map_attack_to_mitre(attack_type="Benign_Traffic", verdict="benign") == []

    # Behavioral anomaly heuristic still populates kill_chain_stage
    anom = map_attack_to_mitre(
        attack_type=None,
        verdict="unknown_anomaly",
        features={"syn_flag_count": 1, "rst_flag_count": 1},
    )
    assert len(anom) == 1
    assert anom[0].technique_id == "T1046"
    assert anom[0].kill_chain_stage == 1

    # Every catalog entry carries a valid kill_chain_stage
    for tid, entry in MITRE_ATTACK_CATALOG.items():
        stage = entry.get("kill_chain_stage")
        assert isinstance(stage, int) and 1 <= stage <= 7, f"{tid} missing valid kill_chain_stage"


def test_replay_campaign_events_map_to_valid_mitre_stages(
    replay_events: List[NormalizedSecurityEvent],
    ground_truth: Dict[str, Any],
):
    """Verify every campaign event in the replay dataset maps to a valid MITRE stage (1-7)."""
    campaign_ids = set(ground_truth["campaign_event_ids"])
    campaign_events = [e for e in replay_events if e.event_id in campaign_ids]
    assert len(campaign_events) == ground_truth["campaign_events"]

    for ev in campaign_events:
        mappings = map_event_to_mitre(
            source_type=ev.source_type,
            raw_signature=ev.raw_signature,
            action=ev.action,
            process_name=ev.process_name,
            metadata=ev.metadata,
        )
        assert mappings, f"Campaign event {ev.event_id} ({ev.source_type}: {ev.raw_signature}) returned no MITRE mapping"
        assert all(isinstance(m.kill_chain_stage, int) and 1 <= m.kill_chain_stage <= 7 for m in mappings)

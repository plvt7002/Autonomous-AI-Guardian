"""Causal temporal attack-path graph reconstruction using NetworkX DiGraph.

Constructs a directed acyclic attack graph from correlated ``AlertCluster``
objects by combining:
  1. Temporal ordering (``src.first_seen <= dst.last_seen`` within ``max_time_gap_seconds``)
  2. Entity pivoting (shared IP transitions, host, user, or process across sources)
  3. MITRE ATT&CK kill-chain stage progression (stages 1 through 7)

Exports the reconstructed attack chain in React Flow JSON format with
``nodes``, ``edges``, ``timeline``, and ``root_cause_summary``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import time
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import networkx as nx
from pydantic import BaseModel, Field

from aegis.intelligence.attack_mapping import (
    KILL_CHAIN_STAGE_NAMES,
    MITRE_ATTACK_CATALOG,
    get_kill_chain_stage,
    map_event_to_mitre,
)
from aegis.schemas.alert import MitreAttackMapping
from backend.core.clustering import AlertCluster, SEVERITY_RANK
from backend.core.copilot_bridge import summarize_attack_chain


# --- Pydantic Export Models (React Flow compatible) -------------------------

class ReactFlowPosition(BaseModel):
    x: float
    y: float


class ReactFlowNode(BaseModel):
    id: str
    type: str = "attackStageNode"
    position: ReactFlowPosition
    data: Dict[str, Any] = Field(default_factory=dict)


class ReactFlowEdge(BaseModel):
    id: str
    source: str
    target: str
    type: str = "smoothstep"
    animated: bool = False
    label: str = ""
    data: Dict[str, Any] = Field(default_factory=dict)


class TimelineEntry(BaseModel):
    step: int
    cluster_id: str
    timestamp: datetime
    last_seen: datetime
    stage: int
    stage_name: str
    source_type: str
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    raw_signature: str
    action: str
    severity: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    process_name: Optional[str] = None
    event_count: int
    summary: str


class RootCauseSummary(BaseModel):
    narrative: str
    narrative_provider: str = "offline_template"
    narrative_mode: str = "offline_template"
    narrative_disclosure: str = "Offline Template (no LLM API key configured in .env)"
    patient_zero_host: Optional[str] = None
    initial_attacker_ip: Optional[str] = None
    attacker_ips: List[str] = Field(default_factory=list)
    compromised_hosts: List[str] = Field(default_factory=list)
    compromised_users: List[str] = Field(default_factory=list)
    c2_indicators: List[str] = Field(default_factory=list)
    exfil_destinations: List[str] = Field(default_factory=list)
    kill_chain_stages_detected: List[int] = Field(default_factory=list)
    kill_chain_stage_names: List[str] = Field(default_factory=list)
    critical_path_node_ids: List[str] = Field(default_factory=list)
    total_signal_clusters: int = 0
    total_raw_events_in_chain: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class GraphStats(BaseModel):
    node_count: int
    edge_count: int
    is_dag: bool
    longest_path_length: int
    connected_components: int
    runtime_ms: float


class AttackGraphResult(BaseModel):
    nodes: List[ReactFlowNode] = Field(default_factory=list)
    edges: List[ReactFlowEdge] = Field(default_factory=list)
    timeline: List[TimelineEntry] = Field(default_factory=list)
    root_cause_summary: RootCauseSummary
    stats: GraphStats


# --- Helpers ----------------------------------------------------------------

def _is_external_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)
    except ValueError:
        return False


def _resolve_stage_and_mitre(cluster: AlertCluster) -> Tuple[int, Optional[str], Optional[str]]:
    """Resolve kill-chain stage (1..7) and MITRE tactic/technique for a cluster."""
    tactic = cluster.mitre_tactic
    technique = cluster.mitre_technique

    # Enrich via extended multi-source MITRE mapper if missing
    if not tactic or not technique:
        mapped = map_event_to_mitre(
            source_type=cluster.primary_source_type,
            raw_signature=cluster.raw_signature,
            action=cluster.action,
            process_name=cluster.process_name,
            metadata=cluster.metadata,
        )
        if mapped:
            best = mapped[0]
            tactic = tactic or best.tactic_name
            technique = technique or best.technique_id
            stage = best.kill_chain_stage or get_kill_chain_stage(tactic) or 2
            return stage, tactic, technique

    stage = get_kill_chain_stage(tactic)
    if stage is None:
        # Infer conservatively from action/source when tactic is absent
        sig_low = cluster.raw_signature.lower()
        if "exfil" in sig_low or "tunnel" in sig_low:
            stage = 7
        elif "lateral" in sig_low or "psexec" in sig_low or "wmic" in sig_low:
            stage = 5
        elif "lsass" in sig_low or "kerberoast" in sig_low or "brute" in sig_low or "4625" in sig_low:
            stage = 4
        elif "beacon" in sig_low or "c2" in sig_low:
            stage = 3
        elif "scan" in sig_low or "discovery" in sig_low:
            stage = 1
        elif "persist" in sig_low or "task" in sig_low or "service" in sig_low:
            stage = 6
        else:
            stage = 2
    return stage, tactic, technique


def _entity_pivot(src: AlertCluster, dst: AlertCluster) -> Tuple[List[str], float]:
    """Compute entity pivots and affinity score between two clusters."""
    pivots: List[str] = []
    score = 0.0

    # 1. Directional IP handoff (e.g., A targets host X -> B originates from X)
    if src.dst_ip and dst.src_ip and src.dst_ip == dst.src_ip:
        pivots.append(f"ip_hop:{src.dst_ip}")
        score += 3.0
    elif src.src_ip and dst.src_ip and src.src_ip == dst.src_ip:
        pivots.append(f"src_ip:{src.src_ip}")
        score += 2.2
    elif src.dst_ip and dst.dst_ip and src.dst_ip == dst.dst_ip:
        pivots.append(f"dst_ip:{src.dst_ip}")
        score += 1.6

    # 2. Host continuity
    if src.host and dst.host and src.host.lower() == dst.host.lower():
        pivots.append(f"host:{src.host}")
        score += 2.0

    # 3. User / account continuity
    if src.user and dst.user and src.user.lower() == dst.user.lower():
        pivots.append(f"user:{src.user}")
        score += 2.4

    # 4. Process continuity
    if src.process_name and dst.process_name and src.process_name.lower() == dst.process_name.lower():
        pivots.append(f"process:{src.process_name}")
        score += 1.2

    # 5. Cross-host entity list overlap stored in cluster metadata
    src_hosts = set(src.metadata.get("hosts", []))
    dst_hosts = set(dst.metadata.get("hosts", []))
    shared_hosts = src_hosts & dst_hosts
    if shared_hosts and not (src.host and dst.host and src.host.lower() == dst.host.lower()):
        pivots.append(f"host:{sorted(shared_hosts)[0]}")
        score += 1.5

    return pivots, score


def _is_weak_single_ip_pivot(
    src: AlertCluster,
    tgt: AlertCluster,
    pivots: List[str],
    time_delta_s: float,
    stage_delta: int,
    single_ip_max_time_gap_seconds: int,
) -> bool:
    """Guard against false correlation when alerts share ONLY a single non-directional IP.

    Prevents unrelated alerts behind a corporate NAT/VPN, shared DNS/DC server,
    or noisy scanner from linking solely on a single ``src_ip`` or ``dst_ip``
    when either:
      - The time gap exceeds ``single_ip_max_time_gap_seconds``, or
      - Both clusters carry incompatible entity context (distinct explicit
        ``host`` and distinct explicit ``user``) on a same-stage link or a
        shared ``dst_ip`` link.
    Directional ``ip_hop`` pivots (``src.dst_ip == dst.src_ip``) are preserved.
    """
    if len(pivots) != 1:
        return False
    pivot_kind = pivots[0].split(":", 1)[0]
    if pivot_kind not in {"src_ip", "dst_ip"}:
        return False
    if time_delta_s > single_ip_max_time_gap_seconds:
        return True
    has_incompatible_context = bool(
        src.host
        and tgt.host
        and src.host.lower() != tgt.host.lower()
        and src.user
        and tgt.user
        and src.user.lower() != tgt.user.lower()
    )
    if has_incompatible_context and (stage_delta == 0 or pivot_kind == "dst_ip"):
        return True
    return False


def _edge_id(source: str, target: str) -> str:
    digest = hashlib.sha256(f"{source}->{target}".encode("utf-8")).hexdigest()[:12]
    return f"edge-{digest}"


def _build_reason_label(pivots: List[str], stage_a: int, stage_b: int, time_delta_s: float) -> str:
    if not pivots:
        pivot_str = "temporal"
    else:
        primary = pivots[0].split(":", 1)[0]
        pivot_str = primary.replace("_", " ")
    if stage_b > stage_a:
        return f"S{stage_a}→S{stage_b} ({pivot_str})"
    return f"{pivot_str} (+{int(max(0, time_delta_s))}s)"


# --- Graph Builder ----------------------------------------------------------

class AttackGraphBuilder:
    """Reconstructs causally ordered attack paths using NetworkX DiGraph."""

    def __init__(
        self,
        max_time_gap_seconds: int = 3600,
        max_parents_per_node: int = 2,
        include_noise: bool = False,
        single_ip_max_time_gap_seconds: int = 1800,
    ) -> None:
        self.max_time_gap_seconds = max_time_gap_seconds
        self.max_parents_per_node = max_parents_per_node
        self.include_noise = include_noise
        self.single_ip_max_time_gap_seconds = single_ip_max_time_gap_seconds

    def build(self, clusters: Sequence[AlertCluster]) -> Tuple[nx.DiGraph, AttackGraphResult]:
        start_perf = time.perf_counter()
        graph = nx.DiGraph()

        # Filter to signal clusters by default to keep attack chain clean
        selected = [
            c for c in clusters
            if self.include_noise or not c.is_noise_cluster
        ]
        # Deterministic chronological order
        selected.sort(key=lambda c: (c.first_seen, c.cluster_id))

        if not selected:
            runtime_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
            empty_summary = RootCauseSummary(
                narrative="No high-signal correlated attack clusters detected."
            )
            empty_stats = GraphStats(
                node_count=0,
                edge_count=0,
                is_dag=True,
                longest_path_length=0,
                connected_components=0,
                runtime_ms=runtime_ms,
            )
            return graph, AttackGraphResult(
                root_cause_summary=empty_summary,
                stats=empty_stats,
            )

        # Resolve kill-chain stage & MITRE mapping per cluster
        node_meta: Dict[str, Tuple[AlertCluster, int, Optional[str], Optional[str]]] = {}
        stage_buckets: Dict[int, List[str]] = defaultdict(list)

        for cluster in selected:
            stage, tactic, technique = _resolve_stage_and_mitre(cluster)
            node_meta[cluster.cluster_id] = (cluster, stage, tactic, technique)
            stage_buckets[stage].append(cluster.cluster_id)
            graph.add_node(
                cluster.cluster_id,
                cluster=cluster,
                stage=stage,
                stage_name=KILL_CHAIN_STAGE_NAMES.get(stage, f"Stage {stage}"),
                mitre_tactic=tactic,
                mitre_technique=technique,
            )

        # Causal edge inference:
        # For each target cluster B, rank valid predecessor candidates A satisfying:
        #   - A precedes B chronologically (A.first_seen <= B.first_seen, gap <= max_time_gap_seconds)
        #   - Kill-chain stage moves forward or continues same stage (stage_b >= stage_a)
        #   - Strong entity pivot exists (IP handoff, host, user, or process)
        #   - Never introduces cycles (guaranteed by strict index ordering + stage non-decrease)
        ordered_ids = [c.cluster_id for c in selected]
        for j, tgt_id in enumerate(ordered_ids):
            tgt, stage_b, _, _ = node_meta[tgt_id]
            candidates: List[Tuple[float, str, List[str], float, int]] = []

            for i in range(j):
                src_id = ordered_ids[i]
                src, stage_a, _, _ = node_meta[src_id]

                # Temporal check
                time_delta_s = (tgt.first_seen - src.first_seen).total_seconds()
                if time_delta_s < 0 or time_delta_s > self.max_time_gap_seconds:
                    continue

                # Kill-chain progression check (allow forward or same-stage continuation)
                stage_delta = stage_b - stage_a
                if stage_delta < 0:
                    continue
                if stage_delta == 0 and tgt.primary_source_type == src.primary_source_type and tgt.raw_signature == src.raw_signature:
                    continue

                pivots, pivot_score = _entity_pivot(src, tgt)
                if not pivots or pivot_score <= 0:
                    continue
                if _is_weak_single_ip_pivot(
                    src,
                    tgt,
                    pivots,
                    time_delta_s,
                    stage_delta,
                    self.single_ip_max_time_gap_seconds,
                ):
                    continue

                # Reward minimal forward stage transition + tight temporal proximity
                if stage_delta == 1:
                    stage_bonus = 3.0
                elif stage_delta == 2:
                    stage_bonus = 1.6
                elif stage_delta == 0:
                    stage_bonus = 0.8
                else:
                    stage_bonus = 0.4

                time_bonus = max(0.0, 1.5 - (time_delta_s / max(self.max_time_gap_seconds, 1)))
                sev_bonus = SEVERITY_RANK.get(tgt.severity.upper(), 1) * 0.25
                cross_source_bonus = 0.7 if src.primary_source_type != tgt.primary_source_type else 0.0

                total_score = pivot_score + stage_bonus + time_bonus + sev_bonus + cross_source_bonus
                candidates.append((total_score, src_id, pivots, time_delta_s, stage_delta))

            # Select top-K causal predecessors for readability and precision
            candidates.sort(key=lambda item: (-item[0], item[3], item[1]))
            for score, src_id, pivots, time_delta_s, stage_delta in candidates[: self.max_parents_per_node]:
                src, stage_a, _, _ = node_meta[src_id]
                confidence = round(min(0.99, score / 8.5), 2)
                reason = _build_reason_label(pivots, stage_a, stage_b, time_delta_s)
                graph.add_edge(
                    src_id,
                    tgt_id,
                    id=_edge_id(src_id, tgt_id),
                    reason=reason,
                    pivot_entities=pivots,
                    time_delta_s=round(time_delta_s, 1),
                    stage_delta=stage_delta,
                    confidence=confidence,
                    score=round(score, 3),
                )

        # Only entity-pivoted causal edges are created; entity-less temporal
        # fallback edges are intentionally omitted to avoid fabricating links
        # between unrelated alerts.

        # Compute DAG longest (critical) path
        is_dag = nx.is_directed_acyclic_graph(graph)
        critical_path: List[str] = nx.dag_longest_path(graph) if is_dag and graph.number_of_nodes() > 0 else ordered_ids[:1]
        critical_set = set(critical_path)
        critical_edges = {(critical_path[i], critical_path[i + 1]) for i in range(len(critical_path) - 1)}

        # Build layered React Flow nodes (columns = kill-chain stage 1..7)
        rf_nodes: List[ReactFlowNode] = []
        for stage in sorted(stage_buckets.keys()):
            ids_in_stage = sorted(
                stage_buckets[stage],
                key=lambda cid: (node_meta[cid][0].first_seen, cid),
            )
            x_pos = float((stage - 1) * 340)
            for lane_idx, cid in enumerate(ids_in_stage):
                cluster, st, tactic, technique = node_meta[cid]
                y_pos = float(lane_idx * 175)
                rf_nodes.append(
                    ReactFlowNode(
                        id=cid,
                        type="attackStageNode",
                        position=ReactFlowPosition(x=x_pos, y=y_pos),
                        data={
                            "label": cluster.raw_signature,
                            "stage": st,
                            "stage_name": KILL_CHAIN_STAGE_NAMES.get(st, f"Stage {st}"),
                            "source_type": cluster.primary_source_type,
                            "source_types": cluster.source_types,
                            "action": cluster.action,
                            "severity": cluster.severity,
                            "mitre_tactic": tactic,
                            "mitre_technique": technique,
                            "src_ip": cluster.src_ip,
                            "dst_ip": cluster.dst_ip,
                            "host": cluster.host,
                            "user": cluster.user,
                            "process_name": cluster.process_name,
                            "event_count": cluster.event_count,
                            "first_seen": cluster.first_seen.isoformat(),
                            "last_seen": cluster.last_seen.isoformat(),
                            "on_critical_path": cid in critical_set,
                            "in_degree": graph.in_degree(cid),
                            "out_degree": graph.out_degree(cid),
                        },
                    )
                )

        # Build React Flow edges
        rf_edges: List[ReactFlowEdge] = []
        for src_id, tgt_id, attrs in graph.edges(data=True):
            is_critical = (src_id, tgt_id) in critical_edges
            rf_edges.append(
                ReactFlowEdge(
                    id=attrs["id"],
                    source=src_id,
                    target=tgt_id,
                    type="smoothstep",
                    animated=is_critical,
                    label=attrs["reason"],
                    data={
                        "reason": attrs["reason"],
                        "pivot_entities": attrs["pivot_entities"],
                        "time_delta_s": attrs["time_delta_s"],
                        "stage_delta": attrs["stage_delta"],
                        "confidence": attrs["confidence"],
                        "on_critical_path": is_critical,
                    },
                )
            )

        # Build chronological timeline
        timeline: List[TimelineEntry] = []
        for step, cid in enumerate(ordered_ids, start=1):
            cluster, st, tactic, technique = node_meta[cid]
            host_str = f" on {cluster.host}" if cluster.host else ""
            user_str = f" ({cluster.user})" if cluster.user else ""
            tech_str = f" [{technique}]" if technique else ""
            timeline.append(
                TimelineEntry(
                    step=step,
                    cluster_id=cid,
                    timestamp=cluster.first_seen,
                    last_seen=cluster.last_seen,
                    stage=st,
                    stage_name=KILL_CHAIN_STAGE_NAMES.get(st, f"Stage {st}"),
                    source_type=cluster.primary_source_type,
                    mitre_tactic=tactic,
                    mitre_technique=technique,
                    raw_signature=cluster.raw_signature,
                    action=cluster.action,
                    severity=cluster.severity,
                    src_ip=cluster.src_ip,
                    dst_ip=cluster.dst_ip,
                    host=cluster.host,
                    user=cluster.user,
                    process_name=cluster.process_name,
                    event_count=cluster.event_count,
                    summary=f"[S{st}] {cluster.raw_signature}{tech_str}{host_str}{user_str} ×{cluster.event_count}",
                )
            )

        # Extract compromised entities & root-cause summary
        attacker_ips: Set[str] = set()
        exfil_destinations: Set[str] = set()
        compromised_hosts: Set[str] = set()
        compromised_users: Set[str] = set()
        c2_indicators: Set[str] = set()
        stages_seen = sorted(stage_buckets.keys())

        for cid in ordered_ids:
            c, st, _, _ = node_meta[cid]
            if _is_external_ip(c.src_ip):
                attacker_ips.add(c.src_ip)  # type: ignore[arg-type]
            if _is_external_ip(c.dst_ip):
                if st >= 7:
                    exfil_destinations.add(c.dst_ip)  # type: ignore[arg-type]
                elif st in {2, 3}:
                    attacker_ips.add(c.dst_ip)  # type: ignore[arg-type]
            if c.host and st >= 2:
                compromised_hosts.add(c.host)
            if c.user and st >= 2:
                compromised_users.add(c.user)
            if st in {3, 7}:
                qname = c.metadata.get("query_name")
                if isinstance(qname, str) and qname:
                    c2_indicators.add(qname)
                for q in c.metadata.get("query_names", []) or []:
                    if isinstance(q, str) and q:
                        c2_indicators.add(q)

        patient_zero_host = next(
            (node_meta[cid][0].host for cid in ordered_ids if node_meta[cid][0].host and node_meta[cid][1] in {1, 2}),
            sorted(compromised_hosts)[0] if compromised_hosts else None,
        )
        initial_attacker_ip = next(
            (node_meta[cid][0].src_ip for cid in ordered_ids if _is_external_ip(node_meta[cid][0].src_ip)),
            sorted(attacker_ips)[0] if attacker_ips else None,
        )
        stage_names = [KILL_CHAIN_STAGE_NAMES.get(s, f"Stage {s}") for s in stages_seen]
        total_events_in_chain = sum(c.event_count for c in selected)

        seen_techs: Set[str] = set()
        chain_mitre_mappings: List[MitreAttackMapping] = []
        for cid in ordered_ids:
            _, _, tac, tech = node_meta[cid]
            if tech and tech not in seen_techs:
                seen_techs.add(tech)
                cat = MITRE_ATTACK_CATALOG.get(tech, {})
                chain_mitre_mappings.append(
                    MitreAttackMapping(
                        tactic_id=cat.get("tactic_id", "TA0000"),
                        tactic_name=tac or cat.get("tactic_name", "Unknown"),
                        technique_id=tech,
                        technique_name=cat.get("technique_name", tech),
                        confidence=0.90,
                    )
                )

        narrative, narrative_provider, narrative_mode, narrative_disclosure = summarize_attack_chain(
            stage_names=stage_names,
            signal_cluster_count=len(selected),
            total_raw_events=total_events_in_chain,
            initial_attacker_ip=initial_attacker_ip,
            patient_zero_host=patient_zero_host,
            attacker_ips=sorted(attacker_ips),
            compromised_hosts=sorted(compromised_hosts),
            compromised_users=sorted(compromised_users),
            exfil_destinations=sorted(exfil_destinations),
            mitre_mappings=chain_mitre_mappings,
            edge_count=graph.number_of_edges(),
        )

        runtime_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)

        summary = RootCauseSummary(
            narrative=narrative,
            narrative_provider=narrative_provider,
            narrative_mode=narrative_mode,
            narrative_disclosure=narrative_disclosure,
            patient_zero_host=patient_zero_host,
            initial_attacker_ip=initial_attacker_ip,
            attacker_ips=sorted(attacker_ips),
            compromised_hosts=sorted(compromised_hosts),
            compromised_users=sorted(compromised_users),
            c2_indicators=sorted(c2_indicators)[:20],
            exfil_destinations=sorted(exfil_destinations),
            kill_chain_stages_detected=stages_seen,
            kill_chain_stage_names=stage_names,
            critical_path_node_ids=critical_path,
            total_signal_clusters=len(selected),
            total_raw_events_in_chain=total_events_in_chain,
            first_seen=selected[0].first_seen,
            last_seen=selected[-1].last_seen,
        )

        stats = GraphStats(
            node_count=graph.number_of_nodes(),
            edge_count=graph.number_of_edges(),
            is_dag=is_dag,
            longest_path_length=len(critical_path),
            connected_components=nx.number_weakly_connected_components(graph) if graph.number_of_nodes() > 0 else 0,
            runtime_ms=runtime_ms,
        )

        return graph, AttackGraphResult(
            nodes=rf_nodes,
            edges=rf_edges,
            timeline=timeline,
            root_cause_summary=summary,
            stats=stats,
        )


def build_attack_graph(
    clusters: Sequence[AlertCluster],
    max_time_gap_seconds: int = 3600,
    max_parents_per_node: int = 2,
    include_noise: bool = False,
    single_ip_max_time_gap_seconds: int = 1800,
) -> AttackGraphResult:
    """Convenience wrapper returning the React Flow JSON-compatible ``AttackGraphResult``."""
    builder = AttackGraphBuilder(
        max_time_gap_seconds=max_time_gap_seconds,
        max_parents_per_node=max_parents_per_node,
        include_noise=include_noise,
        single_ip_max_time_gap_seconds=single_ip_max_time_gap_seconds,
    )
    _, result = builder.build(clusters)
    return result

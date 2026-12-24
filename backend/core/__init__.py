"""Core alert correlation, clustering, attack-graph, and SOAR bridge primitives."""

from backend.core.attack_graph import (
    AttackGraphBuilder,
    AttackGraphResult,
    GraphStats,
    ReactFlowEdge,
    ReactFlowNode,
    RootCauseSummary,
    TimelineEntry,
    build_attack_graph,
)
from backend.core.clustering import (
    AlertCluster,
    AlertClusterer,
    ClusteringResult,
    CompressionStats,
    cluster_events,
)
from backend.core.soar_bridge import generate_chain_playbooks

__all__ = [
    "AlertCluster",
    "AlertClusterer",
    "AttackGraphBuilder",
    "AttackGraphResult",
    "ClusteringResult",
    "CompressionStats",
    "GraphStats",
    "ReactFlowEdge",
    "ReactFlowNode",
    "RootCauseSummary",
    "TimelineEntry",
    "build_attack_graph",
    "cluster_events",
    "generate_chain_playbooks",
]

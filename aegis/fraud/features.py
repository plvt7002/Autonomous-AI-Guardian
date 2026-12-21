"""Feature extraction and representation engineering for graph nodes and accounts."""

import math
from typing import Any, Dict, List, Tuple
import numpy as np

from aegis.fraud.graph import EntityGraph

# Standard 10-dimensional node feature representation:
# 1. Degree
# 2. Unique Devices Count
# 3. Unique IPs Count
# 4. Unique Cards Count
# 5. Unique Merchants Count
# 6. Transaction Count
# 7. Log Total Amount: log1p(total_amount)
# 8. Log Mean Amount: log1p(mean_amount)
# 9. Shared Devices Count (with other accounts)
# 10. Shared IPs Count (with other accounts)

FEATURE_NAMES = [
    "degree",
    "unique_devices",
    "unique_ips",
    "unique_cards",
    "unique_merchants",
    "tx_count",
    "log_total_amount",
    "log_mean_amount",
    "shared_devices_count",
    "shared_ips_count",
]


def extract_account_features(
    account_id: str,
    entity_graph: EntityGraph,
) -> Dict[str, float]:
    """Extract graph structural and transaction behavioral features for a single account without target leakage."""
    acc_node = entity_graph.get_account_node_id(account_id)
    if not entity_graph.graph.has_node(acc_node):
        return {k: 0.0 for k in FEATURE_NAMES}

    degree = float(entity_graph.graph.degree(acc_node))
    neighbors = entity_graph.get_account_neighbors(account_id)
    shared = entity_graph.get_shared_entity_counts(account_id)
    stats = entity_graph.get_account_stats(account_id)

    tx_count = float(stats["count"])
    total_amount = float(stats["total_amount"])
    mean_amount = (total_amount / tx_count) if tx_count > 0 else 0.0

    return {
        "degree": degree,
        "unique_devices": float(len(neighbors["devices"])),
        "unique_ips": float(len(neighbors["ips"])),
        "unique_cards": float(len(neighbors["cards"])),
        "unique_merchants": float(len(neighbors["merchants"])),
        "tx_count": tx_count,
        "log_total_amount": float(math.log1p(max(0.0, total_amount))),
        "log_mean_amount": float(math.log1p(max(0.0, mean_amount))),
        "shared_devices_count": float(shared["shared_devices"]),
        "shared_ips_count": float(shared["shared_ips"]),
    }


def extract_node_feature_vector(
    node_id: str,
    entity_graph: EntityGraph,
) -> np.ndarray:
    """Extract standard numeric feature vector for any node in the graph for GNN tensor creation."""
    if not entity_graph.graph.has_node(node_id):
        return np.zeros(len(FEATURE_NAMES), dtype=np.float32)

    data = entity_graph.graph.nodes[node_id]
    e_type = data.get("entity_type")

    if e_type == "ACCOUNT":
        raw_acc_id = data.get("entity_id", node_id.replace("acc:", ""))
        feat_dict = extract_account_features(raw_acc_id, entity_graph)
        return np.array([feat_dict[k] for k in FEATURE_NAMES], dtype=np.float32)

    # For non-account entity nodes (Device, IP, Card, Merchant), construct structural features
    deg = float(entity_graph.graph.degree(node_id))
    type_idx = {"DEVICE": 1.0, "IP": 2.0, "CARD": 3.0, "MERCHANT": 4.0}.get(e_type, 0.0)

    # Count connected accounts
    conn_accounts = sum(
        1 for n in entity_graph.graph.neighbors(node_id)
        if entity_graph.graph.nodes[n].get("entity_type") == "ACCOUNT"
    )

    vec = np.zeros(len(FEATURE_NAMES), dtype=np.float32)
    vec[0] = deg
    vec[1] = type_idx
    vec[8] = float(conn_accounts) if e_type == "DEVICE" else 0.0
    vec[9] = float(conn_accounts) if e_type == "IP" else 0.0
    return vec


def build_graph_feature_matrix(
    entity_graph: EntityGraph,
) -> Tuple[np.ndarray, List[str], Dict[str, int]]:
    """Build full node feature matrix X and mapping dicts for all nodes in the graph."""
    nodes = list(entity_graph.graph.nodes())
    node_to_idx = {n: i for i, n in enumerate(nodes)}

    if not nodes:
        return np.zeros((0, len(FEATURE_NAMES)), dtype=np.float32), [], {}

    feature_rows = []
    for node_id in nodes:
        vec = extract_node_feature_vector(node_id, entity_graph)
        feature_rows.append(vec)

    X = np.vstack(feature_rows)
    return X, nodes, node_to_idx

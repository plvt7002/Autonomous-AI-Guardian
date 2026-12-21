"""Suspicious Subgraph and Coordinated Fraud Ring Discovery Algorithm."""

from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple
import networkx as nx

from aegis.config.logging import get_logger
from aegis.fraud.graph import EntityGraph
from aegis.fraud.schemas import EntityType, FraudRing, FraudRiskLevel

logger = get_logger("fraud.rings")


def discover_fraud_rings(
    entity_graph: EntityGraph,
    min_accounts: int = 3,
    min_risk_threshold: float = 0.50,
) -> List[FraudRing]:
    """Discover coordinated fraud rings using bipartite projection and suspicious entity-sharing subgraphs.

    Identifies clusters of accounts tightly coupled through:
      - Shared physical devices
      - Shared network IP addresses
      - Shared credit/debit card tokens
      - Direct P2P fund transfers
    """
    g = entity_graph.graph
    accounts = entity_graph.get_accounts()

    if len(accounts) < 2:
        return []

    # 1. Construct Account Projection Graph G_proj
    # Nodes: Account IDs
    # Edges: Connected if they share at least one device, IP, card, or direct transfer
    g_proj = nx.Graph()
    for acc in accounts:
        g_proj.add_node(acc)

    # Track sharing evidence between account pairs
    pair_shared_devices = defaultdict(set)
    pair_shared_ips = defaultdict(set)
    pair_shared_cards = defaultdict(set)

    # Iterate through non-account entities and link co-occurring accounts
    for node, data in g.nodes(data=True):
        e_type = data.get("entity_type")
        e_id = data.get("entity_id", node)

        if e_type in [EntityType.DEVICE.value, EntityType.IP.value, EntityType.CARD.value]:
            conn_accs = [
                g.nodes[n].get("entity_id") for n in g.neighbors(node)
                if g.nodes[n].get("entity_type") == EntityType.ACCOUNT.value
            ]
            if len(conn_accs) >= 2:
                for i in range(len(conn_accs)):
                    for j in range(i + 1, len(conn_accs)):
                        u, v = conn_accs[i], conn_accs[j]
                        if u == v:
                            continue
                        pair = tuple(sorted([u, v]))
                        if e_type == EntityType.DEVICE.value:
                            pair_shared_devices[pair].add(e_id)
                        elif e_type == EntityType.IP.value:
                            pair_shared_ips[pair].add(e_id)
                        elif e_type == EntityType.CARD.value:
                            pair_shared_cards[pair].add(e_id)
                        g_proj.add_edge(u, v)

    # Also add direct transaction edges
    for u_node, v_node, e_data in g.edges(data=True):
        if (
            g.nodes[u_node].get("entity_type") == EntityType.ACCOUNT.value
            and g.nodes[v_node].get("entity_type") == EntityType.ACCOUNT.value
        ):
            u_acc = g.nodes[u_node].get("entity_id")
            v_acc = g.nodes[v_node].get("entity_id")
            if u_acc and v_acc and u_acc != v_acc:
                g_proj.add_edge(u_acc, v_acc)

    # 2. Extract Connected Components / Suspicious Clusters
    discovered_rings: List[FraudRing] = []
    ring_counter = 1

    for component in nx.connected_components(g_proj):
        member_accounts = list(component)

        # Filter out isolated single accounts or tiny pairs with no entity sharing
        if len(member_accounts) < 2:
            continue

        # Collect shared infrastructure for this cluster
        cluster_devices: Set[str] = set()
        cluster_ips: Set[str] = set()
        cluster_cards: Set[str] = set()
        cluster_merchants: Set[str] = set()

        device_acc_count: Dict[str, int] = defaultdict(int)
        ip_acc_count: Dict[str, int] = defaultdict(int)

        cluster_tx_count = 0
        cluster_total_amount = 0.0

        for acc in member_accounts:
            nbrs = entity_graph.get_account_neighbors(acc)
            for d in nbrs["devices"]:
                device_acc_count[d] += 1
            for ip in nbrs["ips"]:
                ip_acc_count[ip] += 1
            cluster_cards.update(nbrs["cards"])
            cluster_merchants.update(nbrs["merchants"])

            stats = entity_graph.get_account_stats(acc)
            cluster_tx_count += stats["count"]
            cluster_total_amount += stats["total_amount"]

        # Only count devices/IPs that are shared by >= 2 accounts in the cluster
        for d, count in device_acc_count.items():
            if count >= 2:
                cluster_devices.add(d)

        for ip, count in ip_acc_count.items():
            if count >= 2:
                cluster_ips.add(ip)

        # Skip clusters that have no shared infrastructure and fewer than min_accounts
        if len(cluster_devices) == 0 and len(cluster_ips) == 0 and len(member_accounts) < min_accounts:
            continue

        # 3. Calculate Cluster Risk Score
        risk_score, evidence = _calculate_ring_risk(
            accounts_count=len(member_accounts),
            shared_devices=list(cluster_devices),
            shared_ips=list(cluster_ips),
            shared_cards=list(cluster_cards),
            merchants=list(cluster_merchants),
            total_amount=cluster_total_amount,
            tx_count=cluster_tx_count,
            device_acc_count=device_acc_count,
            ip_acc_count=ip_acc_count,
        )

        if risk_score < min_risk_threshold:
            continue

        # Determine Risk Level
        if risk_score >= 0.80:
            risk_level = FraudRiskLevel.CRITICAL
        elif risk_score >= 0.65:
            risk_level = FraudRiskLevel.HIGH
        elif risk_score >= 0.40:
            risk_level = FraudRiskLevel.MEDIUM
        else:
            risk_level = FraudRiskLevel.LOW

        ring = FraudRing(
            ring_id=f"ring-cluster-{ring_counter:03d}",
            risk_score=round(risk_score, 4),
            risk_level=risk_level,
            accounts=sorted(member_accounts),
            devices=sorted(list(cluster_devices)),
            ips=sorted(list(cluster_ips)),
            cards=sorted(list(cluster_cards)),
            merchants=sorted(list(cluster_merchants)),
            transaction_count=cluster_tx_count,
            total_amount=round(cluster_total_amount, 2),
            evidence=evidence,
        )
        discovered_rings.append(ring)
        ring_counter += 1

    # Sort discovered rings by risk score descending
    discovered_rings.sort(key=lambda r: r.risk_score, reverse=True)
    logger.info(f"[FRAUD_RINGS_DISCOVERED] Found {len(discovered_rings)} suspicious clusters.")
    return discovered_rings


def _calculate_ring_risk(
    accounts_count: int,
    shared_devices: List[str],
    shared_ips: List[str],
    shared_cards: List[str],
    merchants: List[str],
    total_amount: float,
    tx_count: int,
    device_acc_count: Dict[str, int],
    ip_acc_count: Dict[str, int],
) -> Tuple[float, List[str]]:
    """Compute normalized composite risk score and generate concrete structural evidence statements."""
    score = 0.20  # Base clustering prior
    evidence = []

    # 1. Shared Device Evidence (+0.35 max)
    if shared_devices:
        max_dev_sharing = max(device_acc_count.get(d, 0) for d in shared_devices) if shared_devices else 0
        dev_bonus = min(0.35, 0.15 + 0.05 * len(shared_devices) + 0.05 * (max_dev_sharing - 2))
        score += dev_bonus
        evidence.append(
            f"Device Sharing: {len(shared_devices)} distinct device(s) shared across {max_dev_sharing} member accounts."
        )

    # 2. Shared IP Address Evidence (+0.25 max)
    if shared_ips:
        max_ip_sharing = max(ip_acc_count.get(ip, 0) for ip in shared_ips) if shared_ips else 0
        ip_bonus = min(0.25, 0.10 + 0.04 * len(shared_ips) + 0.03 * (max_ip_sharing - 2))
        score += ip_bonus
        evidence.append(
            f"IP Sharing: {len(shared_ips)} IP address(es) reused across {max_ip_sharing} cluster accounts."
        )

    # 3. Cluster Size Multiplier (+0.20 max)
    if accounts_count >= 6:
        score += 0.20
        evidence.append(f"High Density Cluster: {accounts_count} interconnected accounts in syndicate topology.")
    elif accounts_count >= 3:
        score += 0.10
        evidence.append(f"Multi-Account Coordination: {accounts_count} linked accounts.")

    # 4. Multi-Merchant Infiltration Evidence (+0.10)
    if len(merchants) >= 2:
        score += 0.10
        evidence.append(f"Target Merchants: Coordinated transactions across {len(merchants)} distinct merchant endpoints.")

    # 5. Volume & Velocity Evidence (+0.10)
    if total_amount >= 5000.0 or tx_count >= 10:
        score += 0.08
        evidence.append(f"Transaction Velocity: {tx_count} transactions totaling ${total_amount:,.2f}.")

    # Clamp score to [0.0, 1.0]
    final_score = min(1.0, max(0.0, score))
    return final_score, evidence

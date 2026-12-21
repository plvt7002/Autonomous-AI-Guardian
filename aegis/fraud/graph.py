"""Heterogeneous Entity Graph Construction and Topology Management for Fraud Ring Analytics."""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple
import networkx as nx

from aegis.config.logging import get_logger
from aegis.fraud.schemas import (
    EntityType,
    GraphEdgeViz,
    GraphNodeViz,
    GraphVisualizationData,
    RelationType,
    Transaction,
)

logger = get_logger("fraud.graph")


class EntityGraph:
    """Constructs and manages an in-memory heterogeneous entity-relation graph from transaction events."""

    def __init__(self):
        self.graph = nx.Graph()
        self.transactions: List[Transaction] = []
        self._account_tx_stats: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {"count": 0, "total_amount": 0.0, "amounts": [], "timestamps": []}
        )

    def add_transaction(self, tx: Transaction) -> None:
        """Ingest a single transaction event and update nodes and relational edges."""
        self.transactions.append(tx)
        acc_node = f"acc:{tx.account_id}"

        # 1. Ensure Account Node exists
        if not self.graph.has_node(acc_node):
            self.graph.add_node(
                acc_node,
                entity_id=tx.account_id,
                entity_type=EntityType.ACCOUNT.value,
                label=f"Account {tx.account_id}",
                risk_score=0.0,
                ring_id=None,
            )

        # Update account stats
        stats = self._account_tx_stats[tx.account_id]
        stats["count"] += 1
        stats["total_amount"] += float(tx.amount)
        stats["amounts"].append(float(tx.amount))
        stats["timestamps"].append(tx.timestamp)

        # 2. Add Device Node and Edge
        if tx.device_id and tx.device_id.strip():
            dev_node = f"dev:{tx.device_id.strip()}"
            if not self.graph.has_node(dev_node):
                self.graph.add_node(
                    dev_node,
                    entity_id=tx.device_id.strip(),
                    entity_type=EntityType.DEVICE.value,
                    label=f"Device {tx.device_id.strip()}",
                    risk_score=0.0,
                    ring_id=None,
                )
            self._add_or_update_edge(acc_node, dev_node, RelationType.USED_DEVICE.value)

        # 3. Add IP Node and Edge
        if tx.ip_address and tx.ip_address.strip():
            ip_node = f"ip:{tx.ip_address.strip()}"
            if not self.graph.has_node(ip_node):
                self.graph.add_node(
                    ip_node,
                    entity_id=tx.ip_address.strip(),
                    entity_type=EntityType.IP.value,
                    label=f"IP {tx.ip_address.strip()}",
                    risk_score=0.0,
                    ring_id=None,
                )
            self._add_or_update_edge(acc_node, ip_node, RelationType.USED_IP.value)

        # 4. Add Card Node and Edge
        if tx.card_id and tx.card_id.strip():
            card_node = f"card:{tx.card_id.strip()}"
            if not self.graph.has_node(card_node):
                self.graph.add_node(
                    card_node,
                    entity_id=tx.card_id.strip(),
                    entity_type=EntityType.CARD.value,
                    label=f"Card {tx.card_id.strip()[-4:] if len(tx.card_id.strip()) >= 4 else tx.card_id.strip()}",
                    risk_score=0.0,
                    ring_id=None,
                )
            self._add_or_update_edge(acc_node, card_node, RelationType.USED_CARD.value)

        # 5. Add Merchant Node and Edge
        if tx.merchant_id and tx.merchant_id.strip():
            merch_node = f"merch:{tx.merchant_id.strip()}"
            if not self.graph.has_node(merch_node):
                self.graph.add_node(
                    merch_node,
                    entity_id=tx.merchant_id.strip(),
                    entity_type=EntityType.MERCHANT.value,
                    label=f"Merchant {tx.merchant_id.strip()}",
                    risk_score=0.0,
                    ring_id=None,
                )
            self._add_or_update_edge(
                acc_node,
                merch_node,
                RelationType.TRANSACTED_WITH.value,
                weight_inc=float(tx.amount),
            )

        # 6. Add Target Account Node and Edge (P2P Transfer)
        if tx.target_account_id and tx.target_account_id.strip():
            target_acc_node = f"acc:{tx.target_account_id.strip()}"
            if not self.graph.has_node(target_acc_node):
                self.graph.add_node(
                    target_acc_node,
                    entity_id=tx.target_account_id.strip(),
                    entity_type=EntityType.ACCOUNT.value,
                    label=f"Account {tx.target_account_id.strip()}",
                    risk_score=0.0,
                    ring_id=None,
                )
            self._add_or_update_edge(
                acc_node,
                target_acc_node,
                RelationType.TRANSACTED.value,
                weight_inc=float(tx.amount),
            )

    def add_transactions(self, transactions: List[Transaction]) -> None:
        """Batch ingestion of transaction events."""
        for tx in transactions:
            self.add_transaction(tx)
        logger.debug(f"[GRAPH_UPDATED] Nodes: {self.graph.number_of_nodes()}, Edges: {self.graph.number_of_edges()}")

    def _add_or_update_edge(
        self,
        u: str,
        v: str,
        rel_type: str,
        weight_inc: float = 1.0,
    ) -> None:
        """Add edge or increment weight if already present."""
        if self.graph.has_edge(u, v):
            self.graph[u][v]["weight"] = self.graph[u][v].get("weight", 1.0) + weight_inc
            self.graph[u][v]["count"] = self.graph[u][v].get("count", 1) + 1
        else:
            self.graph.add_edge(
                u,
                v,
                relation_type=rel_type,
                weight=weight_inc,
                count=1,
            )

    def get_accounts(self) -> List[str]:
        """List all raw account IDs currently in graph."""
        accounts = []
        for n, data in self.graph.nodes(data=True):
            if data.get("entity_type") == EntityType.ACCOUNT.value:
                accounts.append(data.get("entity_id", n.replace("acc:", "")))
        return accounts

    def get_account_node_id(self, raw_account_id: str) -> str:
        """Return standardized graph node ID for an account."""
        return f"acc:{raw_account_id.strip()}"

    def get_account_stats(self, account_id: str) -> Dict[str, Any]:
        """Retrieve aggregated transaction statistics for an account."""
        return self._account_tx_stats.get(
            account_id,
            {"count": 0, "total_amount": 0.0, "amounts": [], "timestamps": []},
        )

    def get_account_neighbors(self, account_id: str) -> Dict[str, List[str]]:
        """Retrieve connected devices, IPs, cards, and merchants for an account."""
        acc_node = self.get_account_node_id(account_id)
        res: Dict[str, List[str]] = {
            "devices": [],
            "ips": [],
            "cards": [],
            "merchants": [],
            "peer_accounts": [],
        }
        if not self.graph.has_node(acc_node):
            return res

        for neighbor in self.graph.neighbors(acc_node):
            n_data = self.graph.nodes[neighbor]
            e_type = n_data.get("entity_type")
            e_id = n_data.get("entity_id", neighbor)

            if e_type == EntityType.DEVICE.value:
                res["devices"].append(e_id)
            elif e_type == EntityType.IP.value:
                res["ips"].append(e_id)
            elif e_type == EntityType.CARD.value:
                res["cards"].append(e_id)
            elif e_type == EntityType.MERCHANT.value:
                res["merchants"].append(e_id)
            elif e_type == EntityType.ACCOUNT.value:
                res["peer_accounts"].append(e_id)

        return res

    def get_shared_entity_counts(self, account_id: str) -> Dict[str, int]:
        """Compute how many OTHER accounts share this account's devices, IPs, and cards."""
        acc_node = self.get_account_node_id(account_id)
        if not self.graph.has_node(acc_node):
            return {"shared_devices": 0, "shared_ips": 0, "shared_cards": 0, "max_co_accounts": 0}

        shared_devices = 0
        shared_ips = 0
        shared_cards = 0
        co_accounts: Set[str] = set()

        for neighbor in self.graph.neighbors(acc_node):
            n_data = self.graph.nodes[neighbor]
            e_type = n_data.get("entity_type")

            other_accounts = [
                n for n in self.graph.neighbors(neighbor)
                if n != acc_node and self.graph.nodes[n].get("entity_type") == EntityType.ACCOUNT.value
            ]
            co_accounts.update(other_accounts)

            if other_accounts:
                if e_type == EntityType.DEVICE.value:
                    shared_devices += len(other_accounts)
                elif e_type == EntityType.IP.value:
                    shared_ips += len(other_accounts)
                elif e_type == EntityType.CARD.value:
                    shared_cards += len(other_accounts)

        return {
            "shared_devices": shared_devices,
            "shared_ips": shared_ips,
            "shared_cards": shared_cards,
            "max_co_accounts": len(co_accounts),
        }

    def set_account_risk_score(self, account_id: str, risk_score: float, ring_id: Optional[str] = None) -> None:
        """Attach calculated risk score and ring identifier to graph node."""
        acc_node = self.get_account_node_id(account_id)
        if self.graph.has_node(acc_node):
            self.graph.nodes[acc_node]["risk_score"] = round(float(risk_score), 4)
            if ring_id:
                self.graph.nodes[acc_node]["ring_id"] = ring_id

    def to_visualization_data(self) -> GraphVisualizationData:
        """Serialize graph nodes and edges into visualization format for frontend."""
        nodes_viz: List[GraphNodeViz] = []
        edges_viz: List[GraphEdgeViz] = []

        for node_id, data in self.graph.nodes(data=True):
            nodes_viz.append(
                GraphNodeViz(
                    id=node_id,
                    label=data.get("label", node_id),
                    type=data.get("entity_type", "UNKNOWN"),
                    risk_score=data.get("risk_score", 0.0),
                    ring_id=data.get("ring_id"),
                    properties={
                        "entity_id": data.get("entity_id"),
                        "degree": self.graph.degree(node_id),
                    },
                )
            )

        for u, v, data in self.graph.edges(data=True):
            edges_viz.append(
                GraphEdgeViz(
                    source=u,
                    target=v,
                    type=data.get("relation_type", "CONNECTED_TO"),
                    weight=round(float(data.get("weight", 1.0)), 2),
                    properties={"count": data.get("count", 1)},
                )
            )

        return GraphVisualizationData(nodes=nodes_viz, edges=edges_viz)

    def clear(self) -> None:
        """Reset the graph store."""
        self.graph.clear()
        self.transactions.clear()
        self._account_tx_stats.clear()
        logger.info("[GRAPH_RESET] Entity graph cleared.")

    def size(self) -> Tuple[int, int]:
        """Return (num_nodes, num_edges)."""
        return self.graph.number_of_nodes(), self.graph.number_of_edges()

"""GraphSAGE Graph Neural Network architecture and PyTorch Geometric data conversion."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from aegis.config.logging import get_logger
from aegis.fraud.features import build_graph_feature_matrix
from aegis.fraud.graph import EntityGraph

logger = get_logger("fraud.model")

# Check PyTorch Geometric availability
try:
    import torch_geometric
    from torch_geometric.data import Data
    from torch_geometric.nn import SAGEConv
    PYG_AVAILABLE = True
except ImportError:
    PYG_AVAILABLE = False
    Data = None
    SAGEConv = None


class GraphSAGENet(nn.Module):
    """2-Layer GraphSAGE Node Classifier for graph-based fraud scoring."""

    def __init__(
        self,
        in_channels: int = 10,
        hidden_dim: int = 32,
        out_channels: int = 1,
        dropout: float = 0.2,
    ):
        super().__init__()
        if not PYG_AVAILABLE:
            raise RuntimeError("PyTorch Geometric is not installed in the current environment.")

        self.conv1 = SAGEConv(in_channels, hidden_dim)
        self.conv2 = SAGEConv(hidden_dim, out_channels)
        self.dropout = nn.Dropout(p=dropout)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        """Forward pass generating fraud prediction logits for every node."""
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = self.dropout(x)
        logits = self.conv2(x, edge_index)
        return logits.squeeze(-1)


def build_pyg_data(
    entity_graph: EntityGraph,
    labels: Optional[Dict[str, int]] = None,
) -> Optional[Any]:
    """Convert an EntityGraph instance into a PyG Data object."""
    if not PYG_AVAILABLE:
        return None

    g = entity_graph.graph
    if g.number_of_nodes() == 0:
        return None

    X_np, nodes, node_to_idx = build_graph_feature_matrix(entity_graph)
    x = torch.tensor(X_np, dtype=torch.float32)

    # Build bidirectional edge_index tensor
    edge_list_src = []
    edge_list_dst = []
    for u, v in g.edges():
        if u in node_to_idx and v in node_to_idx:
            u_idx = node_to_idx[u]
            v_idx = node_to_idx[v]
            edge_list_src.extend([u_idx, v_idx])
            edge_list_dst.extend([v_idx, u_idx])

    if edge_list_src:
        edge_index = torch.tensor([edge_list_src, edge_list_dst], dtype=torch.long)
    else:
        edge_index = torch.empty((2, 0), dtype=torch.long)

    # Optional binary labels tensor
    y = None
    if labels:
        y_list = [labels.get(n, 0) for n in nodes]
        y = torch.tensor(y_list, dtype=torch.float32)

    data = Data(x=x, edge_index=edge_index, y=y)
    data.node_names = nodes
    data.node_to_idx = node_to_idx
    return data


def save_gnn_model(model: GraphSAGENet, path: str) -> None:
    """Save GraphSAGE model state dictionary to disk."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), str(p))
    logger.info(f"[GNN_SAVED] Saved GraphSAGE model weights to {path}")


def load_gnn_model(
    path: str,
    in_channels: int = 10,
    hidden_dim: int = 32,
) -> Optional[GraphSAGENet]:
    """Load GraphSAGE model state from disk if artifact exists and PyG is available."""
    if not PYG_AVAILABLE:
        logger.warning("[GNN_UNAVAILABLE] PyTorch Geometric is not installed; GraphSAGE cannot be loaded.")
        return None

    p = Path(path)
    if not p.exists():
        logger.debug(f"[GNN_NOT_FOUND] Model file {path} not found. Running baseline graph detector.")
        return None

    try:
        model = GraphSAGENet(in_channels=in_channels, hidden_dim=hidden_dim)
        state_dict = torch.load(str(p), map_location="cpu", weights_only=True)
        model.load_state_dict(state_dict)
        model.eval()
        logger.info(f"[GNN_LOADED] Successfully loaded GraphSAGE model from {path}")
        return model
    except Exception as e:
        logger.warning(f"[GNN_LOAD_ERROR] Failed to load GraphSAGE model from {path}: {e}")
        return None

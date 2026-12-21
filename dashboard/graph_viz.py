"""PyVis Interactive Graph Visualization module for AEGIS Fraud Intelligence.

Renders heterogeneous entity graph topologies (Accounts, Devices, IPs, Cards, Merchants)
with risk color-coding, interactive physics, hover tooltips, and cluster filtering.
"""

from typing import Any, Dict, List, Optional, Set
import networkx as nx
from pyvis.network import Network

NODE_TYPE_CONFIG = {
    "ACCOUNT": {"shape": "dot", "color": "#38bdf8", "size": 18, "icon": "👤"},
    "DEVICE": {"shape": "diamond", "color": "#c084fc", "size": 16, "icon": "📱"},
    "IP": {"shape": "triangle", "color": "#fbbf24", "size": 16, "icon": "🌐"},
    "CARD": {"shape": "square", "color": "#f472b6", "size": 16, "icon": "💳"},
    "MERCHANT": {"shape": "star", "color": "#34d399", "size": 20, "icon": "🏬"},
}

HIGH_RISK_COLOR = "#ef4444"
RING_MEMBER_COLOR = "#dc2626"


def build_pyvis_html(
    graph_data: Dict[str, Any],
    visible_types: Optional[Set[str]] = None,
    suspicious_only: bool = False,
    highlight_ring_id: Optional[str] = None,
    height: str = "620px",
    width: str = "100%",
) -> str:
    """Generate interactive PyVis HTML canvas from AEGIS graph visualization payload."""
    nodes = graph_data.get("nodes", [])
    edges = graph_data.get("edges", [])

    if not nodes:
        return _empty_graph_html("No entity graph data available. Run transaction analysis to populate the graph.")

    if visible_types is None:
        visible_types = {"ACCOUNT", "DEVICE", "IP", "CARD", "MERCHANT"}

    # Filter nodes based on visible types and suspicious flag
    valid_node_ids: Set[str] = set()
    filtered_nodes: List[Dict[str, Any]] = []

    for n in nodes:
        n_type = n.get("type", "ACCOUNT").upper()
        if n_type not in visible_types:
            continue

        is_suspicious = (
            n.get("risk_score", 0.0) >= 0.5
            or bool(n.get("ring_id"))
            or (highlight_ring_id and n.get("ring_id") == highlight_ring_id)
        )

        if suspicious_only and not is_suspicious:
            continue

        valid_node_ids.add(n.get("id"))
        filtered_nodes.append(n)

    if not filtered_nodes:
        return _empty_graph_html("No nodes match the selected filter criteria.")

    # Filter edges connecting valid nodes
    filtered_edges = [
        e for e in edges
        if e.get("source") in valid_node_ids and e.get("target") in valid_node_ids
    ]

    # Build PyVis Network with embedded inline scripts for Streamlit component rendering
    net = Network(
        height=height,
        width=width,
        bgcolor="#0b0f19",
        font_color="#e2e8f0",
        directed=False,
        cdn_resources="in_line",
    )

    # Configure physics for smooth layout and non-overlapping clusters
    net.set_options(
        """
        {
          "nodes": {
            "borderWidth": 2,
            "borderWidthSelected": 4,
            "font": {
              "color": "#f8fafc",
              "size": 12,
              "face": "Inter, system-ui, sans-serif"
            }
          },
          "edges": {
            "color": {
              "color": "#475569",
              "highlight": "#60a5fa",
              "hover": "#93c5fd",
              "inherit": false
            },
            "smooth": {
              "type": "continuous",
              "roundness": 0.2
            },
            "width": 1.5
          },
          "interaction": {
            "hover": true,
            "tooltipDelay": 150,
            "hideEdgesOnDrag": false,
            "navigationButtons": true,
            "keyboard": true
          },
          "physics": {
            "barnesHut": {
              "gravitationalConstant": -6000,
              "centralGravity": 0.25,
              "springLength": 110,
              "springConstant": 0.04,
              "damping": 0.12,
              "avoidOverlap": 0.60
            },
            "stabilization": {
              "enabled": true,
              "iterations": 150
            }
          }
        }
        """
    )

    # Add Nodes
    for n in filtered_nodes:
        node_id = str(n.get("id"))
        node_label = str(n.get("label", node_id))
        node_type = str(n.get("type", "ACCOUNT")).upper()
        risk_score = float(n.get("risk_score", 0.0))
        ring_id = n.get("ring_id")

        type_cfg = NODE_TYPE_CONFIG.get(node_type, NODE_TYPE_CONFIG["ACCOUNT"])
        shape = type_cfg["shape"]
        base_color = type_cfg["color"]
        size = type_cfg["size"]

        # Highlight high risk or selected ring members
        is_highlighted_ring = highlight_ring_id and ring_id == highlight_ring_id
        if is_highlighted_ring:
            color = RING_MEMBER_COLOR
            size = size + 14
            border_color = "#fca5a5"
        elif risk_score >= 0.7:
            color = HIGH_RISK_COLOR
            size = size + 10
            border_color = "#f87171"
        elif risk_score >= 0.4:
            color = "#f97316"
            size = size + 4
            border_color = "#fdba74"
        else:
            color = base_color
            border_color = "#334155"

        # HTML hover tooltip
        risk_pct = f"{risk_score * 100:.1f}%"
        ring_str = f"<span style='color:#f87171;'>{ring_id}</span>" if ring_id else "None"
        tooltip_html = (
            f"<div style='font-family:sans-serif; padding:6px; font-size:12px; background:#1e293b; color:#f8fafc; border-radius:6px; border:1px solid #475569;'>"
            f"<strong>{type_cfg['icon']} {node_type}</strong>: <code>{node_id}</code><br/>"
            f"<strong>Risk Score:</strong> {risk_pct}<br/>"
            f"<strong>Syndicate Ring:</strong> {ring_str}"
            f"</div>"
        )

        net.add_node(
            n_id=node_id,
            label=node_label,
            title=tooltip_html,
            shape=shape,
            color={"background": color, "border": border_color, "highlight": {"background": "#ef4444", "border": "#ffffff"}},
            size=size,
        )

    # Add Edges
    for e in filtered_edges:
        src = str(e.get("source"))
        dst = str(e.get("target"))
        rel_type = str(e.get("type", "RELATED"))

        edge_title = f"<div style='background:#1e293b; color:#f8fafc; padding:4px 8px; border-radius:4px; font-size:11px;'>{rel_type}</div>"
        net.add_edge(
            src,
            dst,
            title=edge_title,
            label="",
        )

    # Generate complete standalone HTML
    try:
        html_content = net.generate_html()
        # Clean up any leftover non-functional relative script tags from pyvis template
        import re
        html_content = re.sub(r'<script[^>]*node_modules/vis[^>]*>[\s\S]*?</script>', '', html_content)
        html_content = re.sub(r'<script[^>]*lib/bindings[^>]*>[\s\S]*?</script>', '', html_content)
        return html_content
    except Exception as exc:
        return _empty_graph_html(f"Graph rendering encountered an issue: {str(exc)}")


def _empty_graph_html(message: str) -> str:
    """Fallback placeholder HTML when graph is empty."""
    return f"""
    <div style="height:480px; width:100%; display:flex; flex-direction:column; justify-content:center; align-items:center; background:#0b0f19; border:1px dashed #334155; border-radius:8px; color:#94a3b8; font-family:sans-serif; text-align:center; padding:20px;">
        <div style="font-size:36px; margin-bottom:12px;">🕸️</div>
        <h4 style="margin:0 0 8px 0; color:#cbd5e1;">Entity Graph Idle</h4>
        <p style="margin:0; font-size:13px; max-width:400px;">{message}</p>
    </div>
    """

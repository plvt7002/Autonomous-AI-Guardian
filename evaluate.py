#!/usr/bin/env python3
"""Reproducible CLI evaluation harness for AEGIS SOC Alert Correlation.

Runs the real public intrusion datasets in ``data/raw/`` (CIC-IDS2017,
UNSW-NB15, and OTRF Mordor) — plus optionally the simulated multi-source APT
replay dataset — through the exact same parser, clustering, MITRE mapping, and
NetworkX attack-graph pipeline used by the FastAPI backend.

Usage:
    python evaluate.py
    python evaluate.py --format json
    python evaluate.py --include-simulated --format both
    python evaluate.py --output eval_report.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any, Dict, List

from backend.config import get_backend_settings
from backend.core.attack_graph import build_attack_graph
from backend.core.clustering import cluster_events
from backend.data.datasets import (
    load_cicids2017_balanced_slice,
    load_mordor_real_dataset,
    load_unsw_nb15_balanced_slice,
)
from backend.ingestion import IngestionPipeline
from backend.routes.correlation import _compute_mitre_accuracy, _compute_stage_recall
from backend.schemas.events import NormalizedSecurityEvent


def _evaluate_dataset(
    key: str,
    label: str,
    provenance: str,
    events: List[NormalizedSecurityEvent],
    dataset_name: str,
    window_seconds: int = 300,
    entity_window_seconds: int = 900,
) -> Dict[str, Any]:
    """Run clustering, attack-graph reconstruction, and validation metrics on one dataset."""
    t0 = time.perf_counter()
    clustering_res = cluster_events(
        events,
        window_seconds=window_seconds,
        entity_window_seconds=entity_window_seconds,
    )
    graph_res = build_attack_graph(clustering_res.clusters)
    total_runtime_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    mitre_acc = _compute_mitre_accuracy(events)
    stage_recall = _compute_stage_recall(events, graph_res, dataset_name=dataset_name)

    has_ip = any(e.src_ip or e.dst_ip for e in events)
    has_host = any(e.host for e in events)
    notes: List[str] = []
    if not has_ip:
        notes.append("No IP columns in source CSV")
    if not has_host:
        notes.append("No host column in source CSV")
    if mitre_acc.get("accuracy_pct") is not None and mitre_acc["accuracy_pct"] < 100.0:
        missed = mitre_acc["labeled_events"] - mitre_acc["exact_matches"]
        notes.append(f"{missed} unmapped/mismatched MITRE event(s)")
    if stage_recall.get("extra_stages"):
        notes.append(f"Extra inferred stage(s): {stage_recall['extra_stages']}")

    return {
        "key": key,
        "dataset": label,
        "provenance": provenance,
        "raw_alerts": clustering_res.stats.raw_event_count,
        "clustered_incidents": clustering_res.stats.cluster_count,
        "signal_clusters": clustering_res.stats.signal_clusters,
        "noise_clusters": clustering_res.stats.noise_clusters,
        "alert_compression_ratio": clustering_res.stats.compression_ratio,
        "alert_compression_pct": clustering_res.stats.compression_pct,
        "stage_metric_type": stage_recall.get("metric_type"),
        "stage_metric_label": stage_recall.get("metric_label"),
        "is_independent_ground_truth": stage_recall.get("is_independent_ground_truth", False),
        "attack_stage_recall_pct": stage_recall.get("stage_recall_pct"),
        "stages_matched": stage_recall.get("matched_stages", []),
        "stages_detected": stage_recall.get("detected_stages", []),
        "stages_expected": stage_recall.get("expected_stages", []),
        "stages_extra": stage_recall.get("extra_stages", []),
        "mitre_mapping_accuracy_pct": mitre_acc.get("accuracy_pct"),
        "mitre_exact_matches": mitre_acc.get("exact_matches", 0),
        "mitre_labeled_events": mitre_acc.get("labeled_events", 0),
        "correlation_runtime_ms": total_runtime_ms,
        "clustering_runtime_ms": clustering_res.stats.runtime_ms,
        "graph_runtime_ms": graph_res.stats.runtime_ms,
        "graph_nodes": graph_res.stats.node_count,
        "graph_edges": graph_res.stats.edge_count,
        "is_dag": graph_res.stats.is_dag,
        "notes": "; ".join(notes) if notes else "OK",
    }


def _render_markdown(results: List[Dict[str, Any]]) -> str:
    header = (
        "| Dataset | Provenance | Raw Alerts | Clustered Incidents | "
        "Alert Compression Ratio | Stage Recall (GT) / Preservation | MITRE Mapping Agreement (Rule-Aligned) | "
        "Correlation Runtime (ms) |"
    )
    sep = (
        "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    rows = [header, sep]
    for r in results:
        tag = "GT recall" if r.get("is_independent_ground_truth") else "preserv."
        recall_str = (
            f"{r['attack_stage_recall_pct']:.2f}% ({len(r['stages_matched'])}/{len(r['stages_expected'])} {tag})"
            if r["attack_stage_recall_pct"] is not None
            else "N/A"
        )
        mitre_str = (
            f"{r['mitre_mapping_accuracy_pct']:.2f}% ({r['mitre_exact_matches']}/{r['mitre_labeled_events']})"
            if r["mitre_mapping_accuracy_pct"] is not None
            else "N/A"
        )
        comp_str = f"{r['alert_compression_ratio']:.2f}x ({r['alert_compression_pct']:.2f}%)"
        rows.append(
            f"| {r['dataset']} | {r['provenance']} | {r['raw_alerts']} | "
            f"{r['clustered_incidents']} ({r['signal_clusters']} sig / {r['noise_clusters']} noise) | "
            f"{comp_str} | {recall_str} | {mitre_str} | {r['correlation_runtime_ms']:.3f} |"
        )

    details = [
        "",
        "### Graph Topology & Data Notes",
        "| Dataset | Nodes | Edges | Valid DAG | Detected Stages | Notes |",
        "| :--- | ---: | ---: | :---: | :--- | :--- |",
    ]
    for r in results:
        details.append(
            f"| {r['dataset']} | {r['graph_nodes']} | {r['graph_edges']} | "
            f"{'Yes' if r['is_dag'] else 'No'} | {r['stages_detected']} | {r['notes']} |"
        )
    return "\n".join(rows + details)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate AEGIS SOC Alert Correlation across CIC-IDS2017, UNSW-NB15, and Mordor."
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "both"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--include-simulated",
        action="store_true",
        help="Also evaluate the simulated 5,395-event multi-source APT replay dataset.",
    )
    parser.add_argument(
        "--benign-limit",
        type=int,
        default=2000,
        help="Maximum BENIGN/Normal rows to sample for CSV benchmarks (default: 2000).",
    )
    parser.add_argument(
        "--per-attack-limit",
        type=int,
        default=150,
        help="Maximum rows per attack category for CSV benchmarks (default: 150).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write evaluation output.",
    )
    args = parser.parse_args()

    settings = get_backend_settings()
    raw_dir = Path(settings.DATA_RAW_DIR)
    results: List[Dict[str, Any]] = []

    # 1. CIC-IDS2017 (real CSVs)
    cic_events, cic_label = load_cicids2017_balanced_slice(
        raw_dir=raw_dir,
        benign_limit=args.benign_limit,
        per_attack_limit=args.per_attack_limit,
    )
    results.append(
        _evaluate_dataset("cicids2017", cic_label, "real", cic_events, "cicids2017")
    )

    # 2. UNSW-NB15 (real CSV)
    unsw_events, unsw_label = load_unsw_nb15_balanced_slice(
        raw_dir=raw_dir,
        normal_limit=args.benign_limit,
        per_attack_limit=args.per_attack_limit,
    )
    results.append(
        _evaluate_dataset("unsw_nb15", unsw_label, "real", unsw_events, "unsw_nb15")
    )

    # 3. OTRF Mordor (real JSON)
    mordor_events, mordor_label = load_mordor_real_dataset(raw_dir=raw_dir)
    results.append(
        _evaluate_dataset("mordor_real", mordor_label, "real", mordor_events, "mordor")
    )

    # 4. Optional simulated multi-source APT replay
    if args.include_simulated:
        replay_path = Path(settings.REPLAY_DATASET_PATH)
        if replay_path.exists():
            pipeline = IngestionPipeline()
            pipeline.load_normalized_jsonl(replay_path, clear_existing=True)
            replay_events = pipeline.list_events(limit=50000)
            results.append(
                _evaluate_dataset(
                    "multistage_replay",
                    "Multi-Source APT Replay (Simulated)",
                    "simulated",
                    replay_events,
                    "multistage_replay",
                )
            )

    parts: List[str] = []
    if args.format in ("markdown", "both"):
        parts.append(_render_markdown(results))
    if args.format in ("json", "both"):
        parts.append(json.dumps(results, indent=2))
    output_text = "\n\n".join(parts)

    print(output_text)
    if args.output is not None:
        args.output.write_text(output_text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

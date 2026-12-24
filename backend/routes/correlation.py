"""Unified correlation API endpoints: /api/ingest, /api/attack-graph, /api/playbook/approve, /api/metrics."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import time
from typing import Any, Dict, List, Literal, Optional, Set, Union

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from aegis.intelligence.attack_mapping import get_kill_chain_stage, map_event_to_mitre
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.schemas import ActionStatus
from aegis.soar.state import SOARSandboxState
from backend.config import get_backend_settings
from backend.core.attack_graph import AttackGraphResult, build_attack_graph
from backend.core.clustering import ClusteringResult, cluster_events
from backend.core.soar_bridge import generate_chain_playbooks
from backend.data.datasets import (
    load_cicids2017_balanced_slice,
    load_mordor_real_dataset,
    load_unsw_nb15_balanced_slice,
)
from backend.ingestion import IngestionPipeline, PARSER_REGISTRY
from backend.schemas.events import NormalizedSecurityEvent


router = APIRouter(prefix="/api", tags=["Correlation & Attack Graph"])


# --- Request / Response Schemas ---------------------------------------------

class IngestPayload(BaseModel):
    """Flexible ingestion request for /api/ingest."""

    events: Optional[List[NormalizedSecurityEvent]] = Field(
        default=None, description="Pre-normalized events to ingest directly"
    )
    replay: bool = Field(
        default=False, description="Load the bundled 5,395-event multi-stage replay dataset"
    )
    preset: Optional[Literal["mordor_apt", "mordor_real", "cicids2017", "unsw_nb15"]] = Field(
        default=None, description="Named replay preset selectable from the frontend workbench"
    )
    parser: Optional[Literal["cicids2017", "unsw_nb15", "mordor"]] = Field(
        default=None, description="Dataset parser to run on file_path"
    )
    file_path: Optional[str] = Field(default=None, description="Path to dataset file when parser is set")
    limit: Optional[int] = Field(default=None, ge=1, le=100000)
    skip_benign: bool = Field(default=False)
    clear_existing: bool = Field(default=True)
    window_seconds: int = Field(default=300, ge=1, le=3600)
    entity_window_seconds: int = Field(default=900, ge=1, le=7200)
    trigger_soar: bool = Field(default=True)


class UploadIngestPayload(BaseModel):
    """JSON payload for custom CSV/JSON/JSONL upload from the React workbench."""

    filename: str = Field(..., min_length=1)
    content: str = Field(..., min_length=1)
    parser: Literal["auto", "cicids2017", "unsw_nb15", "mordor", "normalized"] = Field(default="auto")
    limit: Optional[int] = Field(default=10000, ge=1, le=100000)
    skip_benign: bool = Field(default=False)
    clear_existing: bool = Field(default=True)
    window_seconds: int = Field(default=300, ge=1, le=3600)
    entity_window_seconds: int = Field(default=900, ge=1, le=7200)
    trigger_soar: bool = Field(default=True)


class PlaybookApprovalPayload(BaseModel):
    """Request payload for /api/playbook/approve."""

    action_id: str = Field(..., min_length=1, description="Pending SOAR mitigation action ID")
    approved_by: str = Field(default="soc_analyst", min_length=1)
    decision: Literal["approve", "reject"] = Field(default="approve")
    reason: Optional[str] = Field(default=None)


# --- Thread-safe Correlation State Cache ------------------------------------

class _CorrelationState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.clustering: Optional[ClusteringResult] = None
        self.graph: Optional[AttackGraphResult] = None
        self.soar_summary: Optional[Dict[str, Any]] = None
        self.mitre_accuracy: Optional[Dict[str, Any]] = None
        self.attack_stage_recall: Optional[Dict[str, Any]] = None
        self.events_count: int = 0
        self.total_runtime_ms: float = 0.0
        self.validation_runtime_ms: float = 0.0
        self.dataset_key: str = "mordor_apt"
        self.dataset_label: str = "Multi-Source APT Replay (Simulated)"
        self.dataset_provenance: str = "simulated"
        self.preset_category: str = "full_attack_path_soar"
        self.preset_badge: str = "Full Attack-Path + SOAR"

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "clustering": self.clustering,
                "graph": self.graph,
                "soar_summary": self.soar_summary,
                "mitre_accuracy": self.mitre_accuracy,
                "attack_stage_recall": self.attack_stage_recall,
                "events_count": self.events_count,
                "total_runtime_ms": self.total_runtime_ms,
                "validation_runtime_ms": self.validation_runtime_ms,
                "dataset_key": self.dataset_key,
                "dataset_label": self.dataset_label,
                "dataset_provenance": self.dataset_provenance,
                "preset_category": self.preset_category,
                "preset_badge": self.preset_badge,
            }


_STATE = _CorrelationState()
_BENCHMARK_CACHE_LOCK = threading.Lock()
_BENCHMARK_CACHE: Optional[List[Dict[str, Any]]] = None


# --- Metrics Computation Helpers --------------------------------------------

def _compute_mitre_accuracy(events: List[NormalizedSecurityEvent]) -> Dict[str, Any]:
    """Evaluate map_event_to_mitre accuracy against events carrying ground-truth MITRE labels."""
    labeled = [e for e in events if e.mitre_technique]
    if not labeled:
        return {"labeled_events": 0, "exact_matches": 0, "stage_matches": 0, "accuracy_pct": None}

    exact_matches = 0
    stage_matches = 0
    for ev in labeled:
        preds = map_event_to_mitre(
            source_type=str(ev.source_type),
            raw_signature=ev.raw_signature,
            action=ev.action,
            process_name=ev.process_name,
            metadata=ev.metadata,
        )
        pred_ids = {p.technique_id for p in preds}
        expected_id = ev.mitre_technique.upper()
        if expected_id in pred_ids:
            exact_matches += 1
        expected_stage = get_kill_chain_stage(ev.mitre_tactic)
        pred_stages = {p.kill_chain_stage for p in preds if p.kill_chain_stage is not None}
        if expected_stage is not None and expected_stage in pred_stages:
            stage_matches += 1

    total = len(labeled)
    return {
        "labeled_events": total,
        "exact_matches": exact_matches,
        "stage_matches": stage_matches,
        "accuracy_pct": round((exact_matches / total) * 100.0, 2),
        "stage_accuracy_pct": round((stage_matches / total) * 100.0, 2),
    }


def _compute_stage_recall(
    events: List[NormalizedSecurityEvent],
    graph_result: AttackGraphResult,
    dataset_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute stage coverage honestly:

    - When ``multistage_replay`` runs, compare reconstructed graph stages against
      the external ``multistage_attack_ground_truth.json`` file (independent
      ground truth -> ``Attack-Stage Recall``).
    - For real public datasets without an external campaign GT file, compare
      stages freshly inferred by ``map_event_to_mitre()`` on the reconstructed
      graph nodes against the dataset's labeled attack/non-benign stages and
      report it transparently as ``Stage Preservation Rate`` (NOT independent
      attack-stage recall).
    """
    inferred_dataset = dataset_name or (
        events[0].dataset if events and events[0].dataset else None
    )

    expected_stages: Set[int] = set()
    is_independent_gt = False

    # 1. Independent external ground-truth JSON for the simulated APT replay
    if inferred_dataset == "multistage_replay":
        gt_path = Path(get_backend_settings().REPLAY_GROUND_TRUTH_PATH)
        if gt_path.exists():
            try:
                gt = json.loads(gt_path.read_text(encoding="utf-8"))
                for s in gt.get("stages", []):
                    st = get_kill_chain_stage(s.get("tactic"))
                    if st is not None:
                        expected_stages.add(st)
                if expected_stages:
                    is_independent_gt = True
            except Exception:
                pass
        if not expected_stages:
            for ev in events:
                if ev.metadata.get("is_campaign") and ev.mitre_tactic:
                    st = get_kill_chain_stage(ev.mitre_tactic)
                    if st is not None:
                        expected_stages.add(st)
        detected_stages = set(graph_result.root_cause_summary.kill_chain_stages_detected)
    else:
        # 2. Real datasets: derive expected stages from labeled attack / non-benign events
        for ev in events:
            if ev.metadata.get("is_attack") is True and ev.mitre_tactic:
                st = get_kill_chain_stage(ev.mitre_tactic)
                if st is not None:
                    expected_stages.add(st)
        if not expected_stages:
            for ev in events:
                sig_low = (ev.raw_signature or "").strip().lower()
                if sig_low in {"benign", "normal", "clean", "allow"}:
                    continue
                if ev.mitre_tactic:
                    st = get_kill_chain_stage(ev.mitre_tactic)
                    if st is not None:
                        expected_stages.add(st)

        # Compute detected stages via map_event_to_mitre() on graph nodes rather
        # than echoing back parser-assigned cluster.mitre_tactic.
        detected_stages = set()
        for node in graph_result.nodes:
            data = node.data or {}
            preds = map_event_to_mitre(
                source_type=str(data.get("source_type") or ""),
                raw_signature=str(data.get("label") or ""),
                action=str(data.get("action") or ""),
                process_name=data.get("process_name"),
                metadata=data,
            )
            for p in preds:
                if p.kill_chain_stage is not None:
                    detected_stages.add(p.kill_chain_stage)

    metric_type = "attack_stage_recall" if is_independent_gt else "stage_preservation_rate"
    metric_label = "Attack-Stage Recall" if is_independent_gt else "Stage Preservation Rate"

    if not expected_stages:
        return {
            "metric_type": metric_type,
            "metric_label": metric_label,
            "is_independent_ground_truth": is_independent_gt,
            "expected_stages": [],
            "detected_stages": sorted(detected_stages),
            "matched_stages": [],
            "missing_stages": [],
            "extra_stages": sorted(detected_stages),
            "stage_recall_pct": None,
        }

    recalled = expected_stages & detected_stages
    return {
        "metric_type": metric_type,
        "metric_label": metric_label,
        "is_independent_ground_truth": is_independent_gt,
        "expected_stages": sorted(expected_stages),
        "detected_stages": sorted(detected_stages),
        "matched_stages": sorted(recalled),
        "missing_stages": sorted(expected_stages - detected_stages),
        "extra_stages": sorted(detected_stages - expected_stages),
        "stage_recall_pct": round((len(recalled) / len(expected_stages)) * 100.0, 2),
    }


def _run_pipeline(
    window_seconds: int = 300,
    entity_window_seconds: int = 900,
    trigger_soar: bool = True,
    dataset_key: Optional[str] = None,
    dataset_label: Optional[str] = None,
    dataset_provenance: Optional[str] = None,
    dataset_name: Optional[str] = None,
    preset_category: Optional[str] = None,
    preset_badge: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute clustering -> causal attack-graph -> SOAR wiring and cache results."""
    t0 = time.perf_counter()
    pipeline = IngestionPipeline.get_instance()
    # Fetch all ingested events (up to 50k)
    events = pipeline.list_events(limit=50000)

    clustering_res = cluster_events(
        events,
        window_seconds=window_seconds,
        entity_window_seconds=entity_window_seconds,
    )
    graph_res = build_attack_graph(clustering_res.clusters)
    soar_res = generate_chain_playbooks(graph_res) if trigger_soar else {
        "alerts_evaluated": 0,
        "new_actions_created": 0,
        "actions": [],
        "runtime_ms": 0.0,
    }

    t_val = time.perf_counter()
    mitre_acc = _compute_mitre_accuracy(events)
    stage_recall = _compute_stage_recall(events, graph_res, dataset_name=dataset_name)
    validation_ms = round((time.perf_counter() - t_val) * 1000.0, 3)
    total_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    with _STATE.lock:
        _STATE.clustering = clustering_res
        _STATE.graph = graph_res
        _STATE.soar_summary = soar_res
        _STATE.mitre_accuracy = mitre_acc
        _STATE.attack_stage_recall = stage_recall
        _STATE.events_count = len(events)
        _STATE.total_runtime_ms = total_ms
        _STATE.validation_runtime_ms = validation_ms
        if dataset_key is not None:
            _STATE.dataset_key = dataset_key
        if dataset_label is not None:
            _STATE.dataset_label = dataset_label
        if dataset_provenance is not None:
            _STATE.dataset_provenance = dataset_provenance
        if preset_category is not None:
            _STATE.preset_category = preset_category
        if preset_badge is not None:
            _STATE.preset_badge = preset_badge
        cur_key = _STATE.dataset_key
        cur_label = _STATE.dataset_label
        cur_prov = _STATE.dataset_provenance
        cur_cat = _STATE.preset_category
        cur_badge = _STATE.preset_badge

    return {
        "clustering": clustering_res,
        "graph": graph_res,
        "soar_summary": soar_res,
        "mitre_accuracy": mitre_acc,
        "attack_stage_recall": stage_recall,
        "events_count": len(events),
        "total_runtime_ms": total_ms,
        "validation_runtime_ms": validation_ms,
        "dataset_key": cur_key,
        "dataset_label": cur_label,
        "dataset_provenance": cur_prov,
        "preset_category": cur_cat,
        "preset_badge": cur_badge,
    }


# --- Endpoints --------------------------------------------------------------

@router.post("/ingest", summary="Ingest Telemetry, Cluster Alerts & Reconstruct Attack Graph")
async def api_ingest(
    payload: Optional[Union[IngestPayload, List[NormalizedSecurityEvent]]] = None,
) -> Dict[str, Any]:
    """Ingest normalized events (list, replay dataset, or parser file) and run full correlation."""
    pipeline = IngestionPipeline.get_instance()
    settings = get_backend_settings()

    dataset_key = "custom"
    dataset_label = "Custom Ingested Events"
    dataset_provenance = "custom"
    dataset_name = None
    preset_category = "custom_ingest"
    preset_badge = "Custom Telemetry"

    if isinstance(payload, list):
        added = pipeline.add_events(payload)
        req = IngestPayload(clear_existing=False)
        ingested_count = added
    else:
        req = payload or IngestPayload(replay=True)
        if req.events is not None:
            if req.clear_existing:
                pipeline.clear()
            ingested_count = pipeline.add_events(req.events)
        elif req.parser and req.file_path:
            try:
                res = pipeline.ingest_file(
                    parser_name=req.parser,
                    file_path=Path(req.file_path),
                    limit=req.limit,
                    skip_benign=req.skip_benign,
                    clear_existing=req.clear_existing,
                )
            except FileNotFoundError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
            ingested_count = res.events_ingested
            dataset_key = req.parser
            dataset_label = f"{req.parser.upper()} ({Path(req.file_path).name})"
            dataset_provenance = "real"
            dataset_name = req.parser
            preset_category = (
                "netflow_benchmark_ipless"
                if req.parser in {"cicids2017", "unsw_nb15"}
                else "full_attack_path_soar"
            )
            preset_badge = (
                "NetFlow Clustering & MITRE Benchmark (IP-less CSV — no entity pivot edges)"
                if req.parser in {"cicids2017", "unsw_nb15"}
                else "Full Attack-Path + SOAR"
            )
        elif req.preset == "cicids2017":
            raw_dir = Path(settings.DATA_RAW_DIR)
            try:
                parsed_events, dataset_label = load_cicids2017_balanced_slice(
                    raw_dir=raw_dir,
                    benign_limit=2000,
                    per_attack_limit=150,
                    overall_limit=req.limit,
                )
            except FileNotFoundError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
            if req.skip_benign:
                parsed_events = [e for e in parsed_events if e.metadata.get("is_attack")]
            if req.clear_existing:
                pipeline.clear()
            ingested_count = pipeline.add_events(parsed_events)
            dataset_key = "cicids2017"
            dataset_provenance = "real"
            dataset_name = "cicids2017"
            preset_category = "netflow_benchmark_ipless"
            preset_badge = "NetFlow Clustering & MITRE Benchmark (IP-less CSV — no entity pivot edges)"
        elif req.preset == "unsw_nb15":
            raw_dir = Path(settings.DATA_RAW_DIR)
            try:
                parsed_events, dataset_label = load_unsw_nb15_balanced_slice(
                    raw_dir=raw_dir,
                    normal_limit=2000,
                    per_attack_limit=150,
                    overall_limit=req.limit,
                )
            except FileNotFoundError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
            if req.skip_benign:
                parsed_events = [e for e in parsed_events if e.metadata.get("is_attack")]
            if req.clear_existing:
                pipeline.clear()
            ingested_count = pipeline.add_events(parsed_events)
            dataset_key = "unsw_nb15"
            dataset_provenance = "real"
            dataset_name = "unsw_nb15"
            preset_category = "netflow_benchmark_ipless"
            preset_badge = "NetFlow Clustering & MITRE Benchmark (IP-less CSV — no entity pivot edges)"
        elif req.preset == "mordor_real":
            raw_dir = Path(settings.DATA_RAW_DIR)
            try:
                parsed_events, dataset_label = load_mordor_real_dataset(
                    raw_dir=raw_dir,
                    limit=req.limit,
                )
            except FileNotFoundError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
            if req.clear_existing:
                pipeline.clear()
            ingested_count = pipeline.add_events(parsed_events)
            dataset_key = "mordor_real"
            dataset_provenance = "real"
            dataset_name = "mordor"
            preset_category = "full_attack_path_soar"
            preset_badge = "Full Attack-Path + SOAR"
        else:
            # Default / mordor_apt: clearly labeled simulated multi-source APT replay
            try:
                res = pipeline.load_normalized_jsonl(
                    Path(settings.REPLAY_DATASET_PATH),
                    clear_existing=req.clear_existing,
                    limit=req.limit,
                )
            except FileNotFoundError as exc:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
            ingested_count = res.events_ingested
            dataset_key = "mordor_apt"
            dataset_label = "Multi-Source APT Replay (Simulated)"
            dataset_provenance = "simulated"
            dataset_name = "multistage_replay"
            preset_category = "full_attack_path_soar"
            preset_badge = "Full Attack-Path + SOAR"

    state = _run_pipeline(
        window_seconds=req.window_seconds,
        entity_window_seconds=req.entity_window_seconds,
        trigger_soar=req.trigger_soar,
        dataset_key=dataset_key,
        dataset_label=dataset_label,
        dataset_provenance=dataset_provenance,
        dataset_name=dataset_name,
        preset_category=preset_category,
        preset_badge=preset_badge,
    )

    clustering: ClusteringResult = state["clustering"]
    graph: AttackGraphResult = state["graph"]

    return {
        "status": "correlated",
        "dataset_key": state["dataset_key"],
        "dataset_label": state["dataset_label"],
        "dataset_provenance": state["dataset_provenance"],
        "preset_category": state["preset_category"],
        "preset_badge": state["preset_badge"],
        "events_ingested": ingested_count,
        "total_events_in_store": state["events_count"],
        "compression_stats": clustering.stats.model_dump(mode="json"),
        "graph_stats": graph.stats.model_dump(mode="json"),
        "attack_stage_recall": state["attack_stage_recall"],
        "mitre_accuracy": state["mitre_accuracy"],
        "soar_summary": {
            "alerts_evaluated": state["soar_summary"]["alerts_evaluated"],
            "new_actions_created": state["soar_summary"]["new_actions_created"],
            "total_chain_actions": len(state["soar_summary"]["actions"]),
            "runtime_ms": state["soar_summary"]["runtime_ms"],
        },
        "total_runtime_ms": state["total_runtime_ms"],
    }


@router.post("/ingest/upload", summary="Upload Custom JSON/JSONL/CSV Dataset")
async def api_ingest_upload(payload: UploadIngestPayload) -> Dict[str, Any]:
    """Parse uploaded JSON, JSONL, or CSV text using the appropriate deterministic parser."""
    pipeline = IngestionPipeline.get_instance()
    fname = payload.filename.lower()
    raw = payload.content.strip()
    detected = payload.parser

    if detected == "auto":
        if fname.endswith(".jsonl") or fname.endswith(".ndjson"):
            first_line = raw.splitlines()[0].strip() if raw else ""
            if '"source_type"' in first_line and '"raw_signature"' in first_line:
                detected = "normalized"
            else:
                detected = "mordor"
        elif fname.endswith(".json"):
            if '"source_type"' in raw[:1200] and '"raw_signature"' in raw[:1200]:
                detected = "normalized"
            else:
                detected = "mordor"
        else:
            header_low = raw.splitlines()[0].lower() if raw else ""
            if "attack_cat" in header_low or "srcip" in header_low:
                detected = "unsw_nb15"
            else:
                detected = "cicids2017"

    suffix = ".jsonl" if detected in {"mordor", "normalized"} else ".csv"
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8") as tmp:
            tmp.write(payload.content)
            tmp_path = Path(tmp.name)

        if detected == "normalized":
            # Support either JSON array or JSONL
            if raw.startswith("["):
                arr = json.loads(raw)
                events = [NormalizedSecurityEvent.model_validate(item) for item in arr[: payload.limit or 10000]]
                if payload.clear_existing:
                    pipeline.clear()
                ingested_count = pipeline.add_events(events)
            else:
                res = pipeline.load_normalized_jsonl(
                    tmp_path, clear_existing=payload.clear_existing, limit=payload.limit
                )
                ingested_count = res.events_ingested
        else:
            res = pipeline.ingest_file(
                parser_name=detected,
                file_path=tmp_path,
                limit=payload.limit,
                skip_benign=payload.skip_benign,
                clear_existing=payload.clear_existing,
            )
            ingested_count = res.events_ingested
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Failed to parse upload: {exc}")
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    state = _run_pipeline(
        window_seconds=payload.window_seconds,
        entity_window_seconds=payload.entity_window_seconds,
        trigger_soar=payload.trigger_soar,
        dataset_key="upload",
        dataset_label=f"Upload: {payload.filename} ({detected})",
        dataset_provenance="upload",
        dataset_name=detected,
    )
    clustering: ClusteringResult = state["clustering"]
    graph: AttackGraphResult = state["graph"]

    return {
        "status": "correlated",
        "filename": payload.filename,
        "parser_used": detected,
        "events_ingested": ingested_count,
        "total_events_in_store": state["events_count"],
        "compression_stats": clustering.stats.model_dump(mode="json"),
        "graph_stats": graph.stats.model_dump(mode="json"),
        "attack_stage_recall": state["attack_stage_recall"],
        "mitre_accuracy": state["mitre_accuracy"],
        "total_runtime_ms": state["total_runtime_ms"],
    }


@router.get("/attack-graph", summary="Get Reconstructed Attack Graph (React Flow JSON)")
async def api_attack_graph(
    auto_load_replay: bool = Query(
        default=False,
        description="If store is empty, load the bundled multi-stage replay dataset automatically",
    ),
    refresh_soar: bool = Query(
        default=False,
        description="Re-evaluate SOAR playbooks for compromised attack-chain entities",
    ),
) -> Dict[str, Any]:
    """Return reconstructed causal attack chain in React Flow JSON format."""
    state = _STATE.snapshot()
    if state["graph"] is None:
        pipeline = IngestionPipeline.get_instance()
        if pipeline.get_stats().total_events == 0 and auto_load_replay:
            settings = get_backend_settings()
            pipeline.load_normalized_jsonl(Path(settings.REPLAY_DATASET_PATH), clear_existing=True)
        state = _run_pipeline(trigger_soar=True)
    elif refresh_soar:
        soar_res = generate_chain_playbooks(state["graph"])
        with _STATE.lock:
            _STATE.soar_summary = soar_res
        state["soar_summary"] = soar_res
    else:
        # Refresh action statuses from sandbox store so approvals show up immediately
        store = SOARSandboxState.get_instance()
        existing_ids = {a["alert_id"] for a in (state["soar_summary"] or {}).get("actions", [])}
        if existing_ids:
            refreshed = [
                a.model_dump(mode="json")
                for a in store.get_actions(limit=500)
                if a.alert_id in existing_ids
            ]
            state["soar_summary"] = {
                **state["soar_summary"],
                "actions": refreshed,
            }

    graph: AttackGraphResult = state["graph"]
    clustering: ClusteringResult = state["clustering"]
    soar_summary = state["soar_summary"] or {"actions": []}

    return {
        "dataset_key": state["dataset_key"],
        "dataset_label": state["dataset_label"],
        "dataset_provenance": state["dataset_provenance"],
        "preset_category": state["preset_category"],
        "preset_badge": state["preset_badge"],
        "nodes": [n.model_dump(mode="json") for n in graph.nodes],
        "edges": [e.model_dump(mode="json") for e in graph.edges],
        "timeline": [t.model_dump(mode="json") for t in graph.timeline],
        "root_cause_summary": graph.root_cause_summary.model_dump(mode="json"),
        "graph_stats": graph.stats.model_dump(mode="json"),
        "compression_stats": clustering.stats.model_dump(mode="json"),
        "playbook_actions": soar_summary["actions"],
    }


@router.post("/playbook/approve", summary="Approve or Reject Staged SOAR Playbook Action")
async def api_playbook_approve(payload: PlaybookApprovalPayload) -> Dict[str, Any]:
    """Human-in-the-loop approval (or rejection) for a pending containment action."""
    store = SOARSandboxState.get_instance()
    try:
        if payload.decision == "reject":
            action = reject_action(
                action_id=payload.action_id,
                rejected_by=payload.approved_by,
                reason=payload.reason or "Rejected by SOC analyst via /api/playbook/approve",
                sandbox=store,
                idempotent=True,
            )
        else:
            action = approve_action(
                action_id=payload.action_id,
                approved_by=payload.approved_by,
                sandbox=store,
                idempotent=True,
            )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    all_actions = store.get_actions(limit=500)
    pending_count = sum(1 for a in all_actions if a.status == ActionStatus.PENDING_APPROVAL.value)

    return {
        "status": action.status,
        "decision": payload.decision,
        "action": action.model_dump(mode="json"),
        "sandbox_metrics": {
            "blocked_ips": store.get_blocked_ips(),
            "isolated_hosts": store.get_isolated_hosts(),
            "disabled_users": store.get_disabled_users(),
            "pending_approvals_count": pending_count,
        },
    }


@router.get("/metrics", summary="Validation Metrics (Compression, Recall, MITRE Accuracy, Runtime)")
async def api_metrics() -> Dict[str, Any]:
    """Return validation metrics required for SOC correlation benchmarking."""
    state = _STATE.snapshot()
    if state["clustering"] is None:
        state = _run_pipeline(trigger_soar=False)

    clustering: ClusteringResult = state["clustering"]
    graph: AttackGraphResult = state["graph"]
    soar_summary = state["soar_summary"] or {"runtime_ms": 0.0, "actions": []}
    store = SOARSandboxState.get_instance()

    clustering_ms = clustering.stats.runtime_ms
    graph_ms = graph.stats.runtime_ms
    soar_ms = soar_summary.get("runtime_ms", 0.0)
    validation_ms = state.get("validation_runtime_ms", 0.0)
    total_ms = state["total_runtime_ms"]
    core_ms = round(clustering_ms + graph_ms, 3)
    overhead_ms = round(max(0.0, total_ms - clustering_ms - graph_ms - soar_ms - validation_ms), 3)

    return {
        "dataset_key": state["dataset_key"],
        "dataset_label": state["dataset_label"],
        "dataset_provenance": state["dataset_provenance"],
        "preset_category": state["preset_category"],
        "preset_badge": state["preset_badge"],
        "alert_compression": {
            "raw_event_count": clustering.stats.raw_event_count,
            "deduplicated_event_count": clustering.stats.deduplicated_event_count,
            "cluster_count": clustering.stats.cluster_count,
            "dedup_reduction_pct": clustering.stats.dedup_reduction_pct,
            "compression_ratio": clustering.stats.compression_ratio,
            "compression_pct": clustering.stats.compression_pct,
            "noise_clusters": clustering.stats.noise_clusters,
            "signal_clusters": clustering.stats.signal_clusters,
        },
        "attack_stage_recall": state["attack_stage_recall"],
        "mitre_mapping_accuracy": state["mitre_accuracy"],
        "correlation_runtime": {
            "clustering_runtime_ms": clustering_ms,
            "graph_runtime_ms": graph_ms,
            "core_correlation_ms": core_ms,
            "soar_runtime_ms": soar_ms,
            "validation_runtime_ms": validation_ms,
            "overhead_runtime_ms": overhead_ms,
            "total_correlation_runtime_ms": total_ms,
        },
        "graph_stats": graph.stats.model_dump(mode="json"),
        "soar_containment": {
            "total_chain_actions": len(soar_summary.get("actions", [])),
            "blocked_ips_count": len(store.get_blocked_ips()),
            "isolated_hosts_count": len(store.get_isolated_hosts()),
            "disabled_users_count": len(store.get_disabled_users()),
        },
    }


def _evaluate_benchmark_entry(
    key: str,
    label: str,
    short_label: str,
    provenance: str,
    events: List[NormalizedSecurityEvent],
    dataset_name: str,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    clustering_res = cluster_events(events, window_seconds=300, entity_window_seconds=900)
    graph_res = build_attack_graph(clustering_res.clusters)
    core_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    mitre_acc = _compute_mitre_accuracy(events)
    stage_recall = _compute_stage_recall(events, graph_res, dataset_name=dataset_name)

    return {
        "key": key,
        "dataset": label,
        "short_label": short_label,
        "provenance": provenance,
        "raw_alerts": clustering_res.stats.raw_event_count,
        "clustered_incidents": clustering_res.stats.cluster_count,
        "signal_clusters": clustering_res.stats.signal_clusters,
        "noise_clusters": clustering_res.stats.noise_clusters,
        "alert_compression_ratio": clustering_res.stats.compression_ratio,
        "alert_compression_pct": clustering_res.stats.compression_pct,
        "stage_metric_label": stage_recall.get("metric_label"),
        "is_independent_ground_truth": stage_recall.get("is_independent_ground_truth", False),
        "stage_recall_pct": stage_recall.get("stage_recall_pct"),
        "stages_matched_count": len(stage_recall.get("matched_stages", [])),
        "stages_expected_count": len(stage_recall.get("expected_stages", [])),
        "mitre_accuracy_pct": mitre_acc.get("accuracy_pct"),
        "mitre_exact_matches": mitre_acc.get("exact_matches", 0),
        "mitre_labeled_events": mitre_acc.get("labeled_events", 0),
        "correlation_runtime_ms": core_ms,
        "clustering_runtime_ms": clustering_res.stats.runtime_ms,
        "graph_runtime_ms": graph_res.stats.runtime_ms,
        "graph_nodes": graph_res.stats.node_count,
        "graph_edges": graph_res.stats.edge_count,
        "is_dag": graph_res.stats.is_dag,
        "is_ipless": graph_res.stats.edge_count == 0 and key in {"cicids2017", "unsw_nb15"},
    }


@router.get("/benchmarks", summary="Cross-Dataset Benchmark Comparison (All 4 Presets)")
async def api_benchmarks(refresh: bool = Query(default=False)) -> Dict[str, Any]:
    """Return cached 4-row benchmark comparison across CIC-IDS2017, UNSW-NB15, OTRF Mordor, and APT Replay."""
    global _BENCHMARK_CACHE
    with _BENCHMARK_CACHE_LOCK:
        if _BENCHMARK_CACHE is not None and not refresh:
            return {"benchmarks": _BENCHMARK_CACHE}

        settings = get_backend_settings()
        raw_dir = Path(settings.DATA_RAW_DIR)
        rows: List[Dict[str, Any]] = []

        # 1. OTRF Mordor (Real)
        try:
            mordor_events, mordor_label = load_mordor_real_dataset(raw_dir=raw_dir)
            rows.append(
                _evaluate_benchmark_entry(
                    "mordor_real", mordor_label, "OTRF Mordor (Real)", "real", mordor_events, "mordor"
                )
            )
        except FileNotFoundError:
            pass

        # 2. Multi-Source APT Replay (Simulated)
        replay_path = Path(settings.REPLAY_DATASET_PATH)
        if replay_path.exists():
            tmp_pipe = IngestionPipeline()
            tmp_pipe.load_normalized_jsonl(replay_path, clear_existing=True)
            replay_events = tmp_pipe.list_events(limit=50000)
            rows.append(
                _evaluate_benchmark_entry(
                    "mordor_apt",
                    "Multi-Source APT Replay (Simulated)",
                    "APT Replay (Simulated)",
                    "simulated",
                    replay_events,
                    "multistage_replay",
                )
            )

        # 3. CIC-IDS2017 (Real, IP-less CSV)
        try:
            cic_events, cic_label = load_cicids2017_balanced_slice(
                raw_dir=raw_dir, benign_limit=2000, per_attack_limit=150
            )
            rows.append(
                _evaluate_benchmark_entry(
                    "cicids2017", cic_label, "CIC-IDS2017 (IP-less CSV)", "real", cic_events, "cicids2017"
                )
            )
        except FileNotFoundError:
            pass

        # 4. UNSW-NB15 (Real, IP-less CSV)
        try:
            unsw_events, unsw_label = load_unsw_nb15_balanced_slice(
                raw_dir=raw_dir, normal_limit=2000, per_attack_limit=150
            )
            rows.append(
                _evaluate_benchmark_entry(
                    "unsw_nb15", unsw_label, "UNSW-NB15 (IP-less CSV)", "real", unsw_events, "unsw_nb15"
                )
            )
        except FileNotFoundError:
            pass

        _BENCHMARK_CACHE = rows
        return {"benchmarks": rows}

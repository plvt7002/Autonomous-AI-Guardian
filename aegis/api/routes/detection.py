"""Detection engine API endpoints for real-time and batch threat scoring."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.detection.inference import AegisDetectionEngine
from aegis.detection.schemas import DetectionResult
from aegis.schemas.alert import Alert

logger = get_logger("api.routes.detection")
router = APIRouter(prefix="/detection", tags=["Detection Engine"])

# Singleton detection engine instance (loaded on-demand or startup)
_ENGINE_INSTANCE: Optional[AegisDetectionEngine] = None


def get_detection_engine() -> AegisDetectionEngine:
    """Retrieve or lazily initialize the AegisDetectionEngine singleton."""
    global _ENGINE_INSTANCE
    if _ENGINE_INSTANCE is None:
        _ENGINE_INSTANCE = AegisDetectionEngine.load_from_models_dir()
    return _ENGINE_INSTANCE


class SingleEventPayload(BaseModel):
    """Payload containing raw event features for detection."""
    event_id: Optional[str] = None
    features: Dict[str, Any]


class BatchEventPayload(BaseModel):
    """Payload containing a batch of raw event feature dictionaries."""
    events: List[Dict[str, Any]]


@router.post("/predict", response_model=DetectionResult, summary="Detect Single Event")
async def predict_single_event(payload: SingleEventPayload) -> DetectionResult:
    """Analyze a single network event telemetry record and return structured detection result."""
    engine = get_detection_engine()
    result = engine.detect_event(payload.features, event_id=payload.event_id)
    return result


@router.post("/predict-alert", response_model=Optional[Alert], summary="Detect and Convert to Alert")
async def predict_and_generate_alert(payload: SingleEventPayload) -> Optional[Alert]:
    """Analyze an event and return an Alert if an intrusion/anomaly is detected, else None."""
    engine = get_detection_engine()
    alert = engine.detect(payload.features)
    return alert


@router.post("/batch", response_model=List[DetectionResult], summary="Detect Batch of Events")
async def predict_batch_events(payload: BatchEventPayload) -> List[DetectionResult]:
    """Process a batch of network telemetry records."""
    engine = get_detection_engine()
    results = [engine.detect_event(evt) for evt in payload.events]
    return results


# In-Memory Replayed Events Store
_REPLAYED_EVENTS_DB: List[Dict[str, Any]] = []


def seed_demo_replayed_events() -> List[Dict[str, Any]]:
    """Seed real CIC-IDS2017 historical events through active engine if store is empty."""
    global _REPLAYED_EVENTS_DB
    if _REPLAYED_EVENTS_DB:
        return _REPLAYED_EVENTS_DB

    from datetime import datetime, timezone
    import json
    from pathlib import Path
    import time

    flows_path = Path(__file__).resolve().parent.parent.parent.parent / "data" / "real_demo_flows.json"
    if not flows_path.exists():
        return []

    try:
        with open(flows_path, "r") as f:
            flows = json.load(f)
    except Exception as exc:
        logger.warning(f"Could not load {flows_path}: {exc}")
        return []

    engine = get_detection_engine()
    seeded = []
    for fl in flows:
        eid = fl.get("event_id")
        feats = fl.get("features", {})
        gt = fl.get("ground_truth_label", "UNKNOWN")
        src_file = fl.get("source_file", "CIC-IDS2017")

        t0 = time.perf_counter()
        det_result = engine.detect_event(feats, event_id=eid)
        lat_ms = max(0.01, (time.perf_counter() - t0) * 1000.0)

        is_alert = (det_result.verdict != "BENIGN")
        pred_label = det_result.attack_type or "BENIGN"

        event_record = {
            "event_id": eid,
            "source_file": src_file,
            "data_provenance": "real_cicids2017_csv",
            "ground_truth_label": gt,
            "raw_dataset_label": fl.get("raw_dataset_label", gt),
            "model_prediction": pred_label,
            "prediction": pred_label,
            "verdict": det_result.verdict,
            "confidence": round(float(det_result.confidence), 4),
            "anomaly_score": round(float(det_result.anomaly_score), 4),
            "is_alert": is_alert,
            "latency_ms": round(lat_ms, 2),
            "detection_latency_ms": round(lat_ms, 2),
            "features": feats,
            "top_features": det_result.top_features,
            "shap_top_features": det_result.top_features,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        seeded.append(event_record)

    _REPLAYED_EVENTS_DB.extend(seeded)
    return _REPLAYED_EVENTS_DB


@router.get("/events", summary="List Replayed / Ingested Network Events")
async def list_replayed_events(limit: int = Query(100, ge=1, le=500)) -> List[Dict[str, Any]]:
    """Retrieve recent replayed historical network telemetry events and their verdicts."""
    return _REPLAYED_EVENTS_DB[:limit]


@router.post("/events", summary="Ingest Replayed Network Event")
async def ingest_replayed_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Ingest a historical event record with ground truth and model output."""
    if "prediction" not in event and "model_prediction" in event:
        event["prediction"] = event["model_prediction"]
    elif "model_prediction" not in event and "prediction" in event:
        event["model_prediction"] = event["prediction"]
    if "detection_latency_ms" not in event and "latency_ms" in event:
        event["detection_latency_ms"] = event["latency_ms"]
    elif "latency_ms" not in event and "detection_latency_ms" in event:
        event["latency_ms"] = event["detection_latency_ms"]
    if "shap_top_features" not in event and "top_features" in event:
        event["shap_top_features"] = event["top_features"]
    elif "top_features" not in event and "shap_top_features" in event:
        event["top_features"] = event["shap_top_features"]

    # Deduplicate by event_id
    eid = event.get("event_id")
    if eid:
        for idx, existing in enumerate(_REPLAYED_EVENTS_DB):
            if existing.get("event_id") == eid:
                _REPLAYED_EVENTS_DB[idx] = event
                return {"status": "updated", "event_id": eid}

    _REPLAYED_EVENTS_DB.insert(0, event)
    if len(_REPLAYED_EVENTS_DB) > 500:
        _REPLAYED_EVENTS_DB.pop()
    return {"status": "ingested", "event_id": eid}


@router.post("/reset", summary="Reset Replayed Events Store")
async def reset_replayed_events() -> Dict[str, Any]:
    """Purge all replayed events in memory."""
    global _REPLAYED_EVENTS_DB
    _REPLAYED_EVENTS_DB.clear()
    return {"status": "reset", "message": "Replayed events store cleared successfully."}


@router.get("/status", summary="Detection Engine Status & Model Metadata")
async def get_engine_status() -> Dict[str, Any]:
    """Get active model parameters, thresholds, and readiness status."""
    engine = get_detection_engine()
    settings = get_settings()

    return {
        "engine_name": engine.name,
        "is_ready": engine.is_ready,
        "provenance": engine.provenance,
        "model_dir": str(engine.model_dir),
        "is_real_data_model": engine.is_real_data_model,
        "thresholds": {
            "known_attack_threshold": engine.known_attack_threshold,
            "anomaly_threshold": engine.anomaly_threshold,
        },
        "supervised_backend": engine.supervised.backend if engine.supervised else None,
        "classes": list(engine.supervised.label_encoder.classes_) if (engine.supervised and hasattr(engine.supervised, "label_encoder")) else [],
        "features_count": len(engine.feature_names),
        "feature_names": engine.feature_names,
        "has_supervised_model": engine.supervised is not None and engine.supervised._is_fitted,
        "has_anomaly_model": engine.anomaly is not None and engine.anomaly._is_fitted,
        "replayed_events_count": len(_REPLAYED_EVENTS_DB),
    }

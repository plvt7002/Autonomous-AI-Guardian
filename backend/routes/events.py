"""Routes for normalized event ingestion, replay loading, and querying."""

from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from backend.config import get_backend_settings
from backend.ingestion import IngestionPipeline, PARSER_REGISTRY
from backend.schemas.events import (
    EventStats,
    IngestionResult,
    NormalizedSecurityEvent,
    ReplayLoadRequest,
)

router = APIRouter(tags=["Events & Ingestion"])


class FileIngestRequest(BaseModel):
    """Request payload for parsing a local dataset file into normalized events."""

    file_path: str = Field(..., description="Absolute or repo-relative path to dataset file")
    limit: Optional[int] = Field(default=5000, ge=1, le=100000)
    skip_benign: bool = Field(default=False)
    clear_existing: bool = Field(default=False)


@router.get("/events", response_model=List[NormalizedSecurityEvent], summary="List Normalized Events")
async def list_events(
    source_type: Optional[str] = Query(None, description="firewall | auth | dns | endpoint"),
    severity: Optional[str] = Query(None, description="LOW | MEDIUM | HIGH | CRITICAL"),
    mitre_technique: Optional[str] = Query(None, description="e.g. T1046, T1110, T1003.001"),
    host: Optional[str] = Query(None),
    user: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=5000),
    offset: int = Query(0, ge=0),
) -> List[NormalizedSecurityEvent]:
    pipeline = IngestionPipeline.get_instance()
    return pipeline.list_events(
        source_type=source_type,
        severity=severity,
        mitre_technique=mitre_technique,
        host=host,
        user=user,
        limit=limit,
        offset=offset,
    )


@router.get("/events/stats", response_model=EventStats, summary="Normalized Event Statistics")
async def event_stats() -> EventStats:
    return IngestionPipeline.get_instance().get_stats()


@router.post("/events/ingest", response_model=IngestionResult, summary="Ingest Pre-Normalized Events")
async def ingest_normalized_events(events: List[NormalizedSecurityEvent]) -> IngestionResult:
    pipeline = IngestionPipeline.get_instance()
    added = pipeline.add_events(events)
    return pipeline._build_result(
        dataset="api_push",
        parser="normalized_json",
        events=events,
        added=added,
    )


@router.post("/ingest/{parser_name}", response_model=IngestionResult, summary="Parse and Ingest Dataset File")
async def ingest_dataset_file(parser_name: str, payload: FileIngestRequest) -> IngestionResult:
    if parser_name.lower() not in PARSER_REGISTRY:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported parser '{parser_name}'. Choose from: {sorted(PARSER_REGISTRY.keys())}",
        )
    pipeline = IngestionPipeline.get_instance()
    try:
        return pipeline.ingest_file(
            parser_name=parser_name,
            file_path=Path(payload.file_path),
            limit=payload.limit,
            skip_benign=payload.skip_benign,
            clear_existing=payload.clear_existing,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))


@router.post("/replay/load", response_model=IngestionResult, summary="Load Multi-Stage Attack Replay Dataset")
async def load_replay_dataset(payload: Optional[ReplayLoadRequest] = None) -> IngestionResult:
    settings = get_backend_settings()
    req = payload or ReplayLoadRequest()
    target = Path(req.path) if req.path else Path(settings.REPLAY_DATASET_PATH)
    pipeline = IngestionPipeline.get_instance()
    try:
        return pipeline.load_normalized_jsonl(
            target,
            clear_existing=req.clear_existing,
            limit=req.limit,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.delete("/events", summary="Clear Ingested Event Store")
async def clear_events() -> dict:
    IngestionPipeline.get_instance().clear()
    return {"status": "cleared"}

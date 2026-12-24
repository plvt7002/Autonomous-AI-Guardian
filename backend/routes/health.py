"""Health and readiness endpoints."""

from datetime import datetime, timezone
from typing import Any, Dict
from fastapi import APIRouter

from backend.config import get_backend_settings
from backend.ingestion import IngestionPipeline

router = APIRouter(tags=["Health"])


@router.get("/health", summary="Backend Health Check")
async def health_check() -> Dict[str, Any]:
    settings = get_backend_settings()
    stats = IngestionPipeline.get_instance().get_stats()
    return {
        "status": "healthy",
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ingested_events": stats.total_events,
    }

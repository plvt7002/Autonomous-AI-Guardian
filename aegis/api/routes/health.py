"""Health check and status API routes."""

from datetime import datetime, timezone
from typing import Dict, Any
from fastapi import APIRouter
from aegis.config.settings import get_settings

router = APIRouter(tags=["Health"])


@router.get("/health", summary="System Health Check")
async def health_check() -> Dict[str, Any]:
    """Returns the overall operational health status of AEGIS and its components."""
    settings = get_settings()
    return {
        "status": "healthy",
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "components": {
            "api": "healthy",
            "config": "healthy",
            "mock_enrichment_mode": settings.MOCK_ENRICHMENT_MODE,
            "soar_auto_response": settings.ENABLE_SOAR_AUTO_RESPONSE,
        }
    }


@router.get("/status", summary="System Status")
async def status_check() -> Dict[str, Any]:
    """Returns quick system status metadata."""
    return await health_check()

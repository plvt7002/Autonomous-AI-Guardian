"""FastAPI routes for Threat Intelligence status and alert enrichment."""

from typing import Any, Dict
from fastapi import APIRouter, HTTPException, status

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.intelligence.attack_mapping import MITRE_ATTACK_CATALOG
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.intelligence.enrich import ThreatIntelEnricher
from aegis.schemas.alert import Alert

logger = get_logger("api.routes.intelligence")
router = APIRouter(prefix="/intelligence", tags=["Threat Intelligence & MITRE"])

_ENRICHER_INSTANCE: ThreatIntelEnricher = ThreatIntelEnricher()


@router.get("/status", summary="Threat Intelligence Engine Status")
async def get_intelligence_status() -> Dict[str, Any]:
    """Retrieve operational status for Threat Intelligence, OTX client, and Local Cache."""
    settings = get_settings()
    cache = SQLiteIOCCache.get_instance()

    return {
        "status": "operational",
        "otx": {
            "enabled": settings.OTX_ENABLED,
            "has_api_key": bool(settings.OTX_API_KEY),
            "timeout_seconds": settings.OTX_TIMEOUT_SECONDS,
        },
        "cache": {
            "backend": "sqlite",
            "db_path": settings.IOC_CACHE_DB_PATH,
            "cached_records_count": cache.count(),
            "ttl_seconds": settings.THREAT_INTEL_CACHE_TTL_SECONDS,
        },
        "mitre_attack": {
            "catalog_version": "v14.1 Enterprise",
            "mapped_techniques_count": len(MITRE_ATTACK_CATALOG),
            "techniques": list(MITRE_ATTACK_CATALOG.keys()),
        },
        "policy": {
            "query_private_ips_externally": settings.QUERY_PRIVATE_IPS_EXTERNALLY,
            "mock_enrichment_fallback": settings.MOCK_ENRICHMENT_MODE,
            "offline_ready": True,
        },
    }


@router.post("/enrich", response_model=Alert, summary="Enrich Alert with Threat Intel & MITRE ATT&CK")
async def enrich_alert_endpoint(alert: Alert) -> Alert:
    """Enrich an existing Alert with IOC threat intelligence, verified MITRE techniques, and severity score."""
    try:
        enriched = _ENRICHER_INSTANCE.enrich(alert)
        return enriched
    except Exception as e:
        logger.error(f"Alert enrichment failed via API: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Enrichment failed: {e}",
        )

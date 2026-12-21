"""FastAPI routes for LLM Cybersecurity Copilot and Incident Investigation Reports."""

from typing import Any, Dict, Optional
from fastapi import APIRouter, HTTPException, Query, status

from aegis.api.routes.alerts import _ALERTS_DB
from aegis.config.logging import get_logger
from aegis.copilot.schemas import CopilotStatus, IncidentReport, ReportGenerateRequest
from aegis.copilot.service import CopilotService
from aegis.schemas.alert import Alert

logger = get_logger("api.routes.copilot")
router = APIRouter(prefix="/copilot", tags=["AI Cybersecurity Copilot"])

_COPILOT_SERVICE = CopilotService.get_instance()


@router.get("/status", response_model=CopilotStatus, summary="Copilot Engine Status")
async def get_copilot_status() -> CopilotStatus:
    """Retrieve operational status, active provider, and report cache metrics."""
    return _COPILOT_SERVICE.get_status()


@router.post("/report", response_model=IncidentReport, summary="Generate Incident Investigation Report")
async def generate_incident_report(request: ReportGenerateRequest) -> IncidentReport:
    """Generate an evidence-bounded incident report from an Alert payload or stored alert_id."""
    alert_obj: Optional[Alert] = None

    if request.alert:
        try:
            alert_obj = Alert.model_validate(request.alert)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid alert payload provided: {e}",
            )
    elif request.alert_id:
        for a in _ALERTS_DB:
            if a.id == request.alert_id:
                alert_obj = a
                break
        if not alert_obj:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert '{request.alert_id}' not found in alerts store.",
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either 'alert_id' or full 'alert' object must be provided in request.",
        )

    try:
        report = _COPILOT_SERVICE.generate_report(alert=alert_obj, force_refresh=request.force_refresh)
        return report
    except Exception as e:
        logger.error(f"[COPILOT_API_ERROR] Report generation failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Report generation failed: {e}",
        )


@router.post("/report/{alert_id}", response_model=IncidentReport, summary="Generate Report for Alert ID")
async def generate_report_by_alert_id(
    alert_id: str,
    force_refresh: bool = Query(False, description="Bypass cache and force regeneration"),
) -> IncidentReport:
    """Retrieve a stored alert by ID and produce an evidence-bounded investigation report."""
    target_alert: Optional[Alert] = None
    for a in _ALERTS_DB:
        if a.id == alert_id:
            target_alert = a
            break

    if not target_alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found in active alerts store.",
        )

    try:
        report = _COPILOT_SERVICE.generate_report(alert=target_alert, force_refresh=force_refresh)
        return report
    except Exception as e:
        logger.error(f"[COPILOT_API_ERROR] Report generation failed for {alert_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Report generation failed: {e}",
        )


@router.post("/reset", summary="Reset Copilot Report Cache")
async def reset_copilot_cache() -> Dict[str, Any]:
    """Purge all cached incident investigation reports in SQLite."""
    _COPILOT_SERVICE.reset_cache()
    return {"status": "reset", "message": "Copilot report cache purged successfully."}


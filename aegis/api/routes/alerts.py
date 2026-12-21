"""Alerts management and ingestion API routes."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union
import uuid
from fastapi import APIRouter, HTTPException, Query, status

from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertCreateRequest,
    AlertSeverity,
    AlertStatus,
    MitreAttackMapping,
    ThreatIntelContext,
    MitigationAction,
)

router = APIRouter(prefix="/alerts", tags=["Alerts"])

# In-Memory Alert Store (starts clean and empty)
_ALERTS_DB: List[Alert] = []


@router.get("", response_model=List[Alert], summary="List Alerts")
async def list_alerts(
    severity: Optional[AlertSeverity] = Query(None, description="Filter by severity"),
    category: Optional[AlertCategory] = Query(None, description="Filter by category"),
    status_filter: Optional[AlertStatus] = Query(None, alias="status", description="Filter by status"),
    limit: int = Query(50, ge=1, le=500, description="Max alerts to return"),
) -> List[Alert]:
    """Retrieve all alerts with optional filtering."""
    results = _ALERTS_DB
    if severity:
        results = [a for a in results if a.severity == severity]
    if category:
        results = [a for a in results if a.category == category]
    if status_filter:
        results = [a for a in results if a.status == status_filter]
    return results[:limit]


@router.post("", response_model=Alert, status_code=status.HTTP_201_CREATED, summary="Create/Ingest Alert")
async def create_alert(payload: Union[Alert, AlertCreateRequest]) -> Alert:
    """Ingest a new alert into the system, preserving ID, metadata, and actions if provided."""
    if isinstance(payload, Alert):
        new_alert = payload
    else:
        new_alert = Alert(
            id=f"aegis-{uuid.uuid4().hex[:8]}",
            timestamp=datetime.now(timezone.utc),
            title=payload.title,
            description=payload.description,
            source=payload.source or "api_ingestion",
            category=payload.category or AlertCategory.NETWORK_INTRUSION,
            severity=payload.severity or AlertSeverity.MEDIUM,
            status=AlertStatus.NEW,
            confidence_score=payload.confidence_score if payload.confidence_score is not None else 0.8,
            raw_event=payload.raw_event or {},
            mitre_attack=payload.mitre_attack or [],
            threat_intel=payload.threat_intel,
            fraud_context=payload.fraud_context,
            mitigation_actions=[],
            metadata=payload.metadata or {},
        )

    # Upsert by ID in memory
    for idx, existing in enumerate(_ALERTS_DB):
        if existing.id == new_alert.id:
            _ALERTS_DB[idx] = new_alert
            return new_alert

    _ALERTS_DB.insert(0, new_alert)
    return new_alert


@router.get("/{alert_id}", response_model=Alert, summary="Get Alert by ID")
async def get_alert(alert_id: str) -> Alert:
    """Retrieve a specific alert by its ID."""
    for alert in _ALERTS_DB:
        if alert.id == alert_id:
            return alert
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Alert with ID '{alert_id}' not found",
    )


@router.post("/reset", summary="Reset Active Alerts Database")
async def reset_alerts() -> Dict[str, Any]:
    """Purge all active alerts in memory."""
    global _ALERTS_DB
    _ALERTS_DB.clear()
    return {"status": "reset", "message": "Alerts store cleared successfully."}


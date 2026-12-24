"""Incident narrative summarization routes backed by ``aegis/copilot/``."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter

from aegis.copilot.context import build_incident_context
from aegis.copilot.prompt import build_copilot_prompt
from aegis.copilot.schemas import IncidentReport
from aegis.schemas.alert import Alert
from backend.core.copilot_bridge import (
    select_copilot_provider,
    summarize_attack_chain,
)

router = APIRouter(prefix="/copilot", tags=["Copilot Summarization"])

__all__ = ["router", "select_copilot_provider", "summarize_attack_chain"]


@router.get("/status", summary="Copilot Provider Status")
async def copilot_status() -> Dict[str, Any]:
    provider, mode, disclosure = select_copilot_provider()
    return {
        "status": "operational",
        "active_provider": getattr(provider, "provider_name", "offline_template"),
        "mode": mode,
        "offline_first": mode == "offline_template",
        "llm_configured": mode == "llm",
        "disclosure": disclosure,
    }


@router.post("/summarize", response_model=IncidentReport, summary="Generate Incident Narrative")
async def summarize_alert(alert: Alert) -> IncidentReport:
    provider, _, _ = select_copilot_provider()
    context = build_incident_context(alert)
    prompt = build_copilot_prompt(context)
    return provider.generate_report(context, prompt)

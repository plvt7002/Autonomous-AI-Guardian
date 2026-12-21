"""AEGIS LLM Cybersecurity Copilot Subsystem."""

from aegis.copilot.context import build_incident_context
from aegis.copilot.guardrails import format_report_markdown, validate_incident_report
from aegis.copilot.prompt import SYSTEM_PROMPT, build_copilot_prompt
from aegis.copilot.providers import (
    BaseLLMProvider,
    HttpLLMProvider,
    MockLLMProvider,
    OfflineTemplateProvider,
)
from aegis.copilot.schemas import (
    CopilotProviderType,
    CopilotStatus,
    IncidentContext,
    IncidentReport,
    ReportGenerateRequest,
)
from aegis.copilot.service import CopilotService

__all__ = [
    "CopilotService",
    "IncidentContext",
    "IncidentReport",
    "CopilotStatus",
    "CopilotProviderType",
    "ReportGenerateRequest",
    "build_incident_context",
    "build_copilot_prompt",
    "SYSTEM_PROMPT",
    "validate_incident_report",
    "format_report_markdown",
    "BaseLLMProvider",
    "OfflineTemplateProvider",
    "MockLLMProvider",
    "HttpLLMProvider",
]

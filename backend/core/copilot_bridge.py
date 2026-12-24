"""Copilot bridge wiring attack-chain summarization into ``aegis/copilot/``.

Selects ``HttpLLMProvider`` whenever a valid LLM API key is configured in
``.env`` (``COPILOT_API_KEY`` or ``OPENAI_API_KEY``), and transparently falls
back to ``OfflineTemplateProvider`` when offline, unconfigured, or if the
upstream request fails or violates evidence-bounded guardrails.
"""

from __future__ import annotations

import os
from typing import List, Optional, Tuple

from aegis.config.settings import get_settings
from aegis.copilot.context import build_incident_context
from aegis.copilot.prompt import build_copilot_prompt
from aegis.copilot.providers import (
    BaseLLMProvider,
    HttpLLMProvider,
    OfflineTemplateProvider,
)
from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    MitreAttackMapping,
    ThreatIntelContext,
)

_PLACEHOLDER_KEYS = {"", "mock", "placeholder", "none", "your-api-key", "sk-placeholder"}


def _resolve_api_key() -> Optional[str]:
    settings = get_settings()
    candidates = [
        settings.COPILOT_API_KEY,
        os.environ.get("COPILOT_API_KEY"),
        os.environ.get("OPENAI_API_KEY"),
    ]
    for raw in candidates:
        if not raw:
            continue
        cleaned = raw.strip()
        if cleaned.lower() in _PLACEHOLDER_KEYS or cleaned.lower().startswith("mock-"):
            continue
        return cleaned
    return None


def select_copilot_provider() -> Tuple[BaseLLMProvider, str, str]:
    """Select active Copilot provider based on ``.env`` configuration.

    Returns ``(provider, mode, disclosure)`` where ``mode`` is ``"llm"`` or
    ``"offline_template"``.
    """
    settings = get_settings()
    api_key = _resolve_api_key()
    if api_key:
        provider = HttpLLMProvider(
            api_key=api_key,
            model=settings.COPILOT_MODEL,
            api_url=settings.COPILOT_API_URL,
            timeout_seconds=settings.COPILOT_TIMEOUT_SECONDS,
        )
        disclosure = (
            f"LLM ({settings.COPILOT_MODEL}) via HttpLLMProvider "
            "(falls back to Offline Template on error/guardrail failure)"
        )
        return provider, "llm", disclosure

    return (
        OfflineTemplateProvider(),
        "offline_template",
        "Offline Template (no LLM API key configured in .env)",
    )


def _plural(count: int, singular: str, plural: Optional[str] = None) -> str:
    return singular if count == 1 else (plural or f"{singular}s")


def summarize_attack_chain(
    *,
    stage_names: List[str],
    signal_cluster_count: int,
    total_raw_events: int,
    initial_attacker_ip: Optional[str],
    patient_zero_host: Optional[str],
    attacker_ips: List[str],
    compromised_hosts: List[str],
    compromised_users: List[str],
    exfil_destinations: List[str],
    mitre_mappings: List[MitreAttackMapping],
    edge_count: Optional[int] = None,
    provider_override: Optional[BaseLLMProvider] = None,
) -> Tuple[str, str, str, str]:
    """Generate an evidence-bounded attack-chain narrative via ``aegis/copilot/``.

    Returns ``(narrative_text, provider_name, mode, disclosure)``.
    """
    if provider_override is not None:
        provider = provider_override
        mode = "llm" if isinstance(provider, HttpLLMProvider) else "offline_template"
        disclosure = (
            f"LLM ({getattr(provider, 'model', provider.provider_name)})"
            if mode == "llm"
            else "Offline Template (provider override)"
        )
    else:
        provider, mode, disclosure = select_copilot_provider()

    stage_chain_text = " -> ".join(stage_names) if stage_names else "Unknown"
    stage_count = len(stage_names)
    stage_word = _plural(stage_count, "Stage", "Stages")
    category_word = _plural(stage_count, "Category", "Categories")
    cluster_word = _plural(signal_cluster_count, "cluster", "clusters")
    event_word = _plural(total_raw_events, "event", "events")
    is_unlinked = edge_count == 0
    alert = Alert(
        id=f"chain-summary-{signal_cluster_count}-{total_raw_events}",
        title=(
            f"Unlinked NetFlow Activity: {stage_count:,} MITRE Tactic {category_word}"
            if is_unlinked
            else f"Multi-Stage Intrusion: {stage_count:,} {stage_word}"
        ),
        description=(
            f"Observed {stage_count:,} MITRE tactic {category_word.lower()} across "
            f"{signal_cluster_count:,} unlinked NetFlow {cluster_word} "
            f"({total_raw_events:,} raw {event_word}): {stage_chain_text}."
            if is_unlinked
            else f"Correlated {total_raw_events:,} raw {event_word} into {signal_cluster_count:,} signal {cluster_word} "
            f"spanning {stage_chain_text}."
        ),
        source="attack_graph_correlator",
        category=AlertCategory.NETWORK_INTRUSION,
        severity=AlertSeverity.CRITICAL if len(stage_names) >= 4 else AlertSeverity.HIGH,
        confidence_score=0.95,
        threat_intel=ThreatIntelContext(
            source_ip=initial_attacker_ip,
            destination_ip=exfil_destinations[0] if exfil_destinations else None,
        ),
        mitre_attack=mitre_mappings[:15],
        metadata={
            "attack_type": (
                f"unlinked NetFlow activity ({stage_chain_text})"
                if is_unlinked
                else f"multi-stage intrusion ({stage_chain_text})"
            ),
            "src_ip": initial_attacker_ip,
            "attack_chain": {
                "stage_count": stage_count,
                "stage_names": stage_names,
                "signal_clusters": signal_cluster_count,
                "total_raw_events": total_raw_events,
                "edge_count": edge_count,
                "initial_attacker_ip": initial_attacker_ip,
                "patient_zero_host": patient_zero_host,
                "attacker_ips": attacker_ips,
                "compromised_hosts": compromised_hosts,
                "compromised_users": compromised_users,
                "exfil_destinations": exfil_destinations,
            },
        },
    )

    context = build_incident_context(alert)
    prompt = build_copilot_prompt(context)
    report = provider.generate_report(context, prompt)

    actual_provider = report.provider or getattr(provider, "provider_name", "offline_template")
    if actual_provider.startswith("http_llm"):
        actual_mode = "llm"
        actual_disclosure = f"Generated by LLM ({actual_provider})"
    else:
        actual_mode = "offline_template"
        fallback_note = next(
            (n for n in report.validation_notes if "fallback" in n.lower()),
            None,
        )
        if fallback_note:
            actual_disclosure = f"Offline Template fallback ({fallback_note})"
        elif mode == "llm":
            actual_disclosure = "Offline Template fallback (LLM unavailable or rejected by guardrails)"
        else:
            actual_disclosure = disclosure

    return report.executive_summary, actual_provider, actual_mode, actual_disclosure

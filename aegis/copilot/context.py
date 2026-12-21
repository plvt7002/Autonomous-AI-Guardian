"""Extraction and normalization of structured IncidentContext from AEGIS Alerts."""

import hashlib
import json
from typing import Any, Dict, List, Optional

from aegis.copilot.schemas import IncidentContext
from aegis.schemas.alert import Alert, AlertCategory


def build_incident_context(alert: Alert) -> IncidentContext:
    """Extract and sanitize all empirical facts from an Alert into an IncidentContext.

    Guarantees:
      - Strictly bounded to empirical facts present in the Alert and attached metadata.
      - No unverified external data or Python runtime objects.
      - Generates a deterministic SHA256 context_hash for cache invalidation.
    """
    cat_str = alert.category.value if hasattr(alert.category, "value") else str(alert.category)
    sev_str = alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity)
    stat_str = alert.status.value if hasattr(alert.status, "value") else str(alert.status)

    # 1. Detection Telemetry Facts
    meta = alert.metadata or {}
    attack_type = meta.get("attack_type")
    if not attack_type and ":" in alert.title:
        attack_type = alert.title.split(":", 1)[1].strip()
    elif not attack_type:
        attack_type = alert.title

    detection_facts: Dict[str, Any] = {
        "verdict": "MALICIOUS" if alert.confidence_score >= 0.70 else "SUSPICIOUS",
        "attack_type": attack_type,
        "source_module": alert.source,
        "detection_confidence": round(float(alert.confidence_score), 4),
    }

    if "anomaly_score" in meta:
        detection_facts["anomaly_score"] = round(float(meta["anomaly_score"]), 4)
    if "detection_method" in meta:
        detection_facts["detection_method"] = str(meta["detection_method"])
    if "shap_top_features" in meta:
        detection_facts["top_contributing_features"] = meta["shap_top_features"]
    elif "top_features" in meta:
        detection_facts["top_contributing_features"] = meta["top_features"]

    # Ingestion & Detection latency
    if "streaming" in meta and isinstance(meta["streaming"], dict):
        det_lat = meta["streaming"].get("detection_latency_ms")
        if det_lat is not None:
            detection_facts["detection_latency_ms"] = det_lat

    # 2. Threat Intelligence Facts
    threat_intel_facts: Optional[Dict[str, Any]] = None
    if alert.threat_intel:
        ti = alert.threat_intel
        threat_intel_facts = {
            "source_ip": ti.source_ip,
            "destination_ip": ti.destination_ip,
            "domain": ti.domain,
            "reputation_score": ti.reputation_score,
            "threat_actors": ti.threat_actors,
            "ioc_matches": ti.ioc_matches,
            "cached": ti.cached,
        }
    elif "threat_intel" in meta and isinstance(meta["threat_intel"], dict):
        threat_intel_facts = meta["threat_intel"]
    elif "enrichment" in meta and isinstance(meta["enrichment"], dict):
        threat_intel_facts = {
            "reputation_score": meta["enrichment"].get("severity_score"),
            "ioc_verdict": meta["enrichment"].get("ioc_verdict"),
            "source": meta["enrichment"].get("source", "offline_ioc_cache"),
        }

    # 3. MITRE ATT&CK Mapping Facts
    mitre_facts: List[Dict[str, Any]] = []
    if alert.mitre_attack:
        for m in alert.mitre_attack:
            mitre_facts.append(
                {
                    "tactic_id": m.tactic_id,
                    "tactic_name": m.tactic_name,
                    "technique_id": m.technique_id,
                    "technique_name": m.technique_name,
                    "confidence": round(float(m.confidence), 2),
                }
            )

    # 4. SOAR Mitigation Facts
    soar_meta = meta.get("soar", {}) if isinstance(meta.get("soar"), dict) else {}
    action_facts: List[Dict[str, Any]] = []
    for act in alert.mitigation_actions:
        action_facts.append(
            {
                "action_id": act.action_id,
                "action_type": act.action_type,
                "target": act.target,
                "status": act.status,
                "approval_required": act.approval_required,
                "approved": act.approved,
                "approved_by": act.approved_by,
                "latency_ms": act.latency_ms,
                "result": act.result,
            }
        )

    soar_facts: Dict[str, Any] = {
        "playbooks_matched": soar_meta.get("playbooks_matched", []),
        "actions": action_facts,
        "action_latency_ms": soar_meta.get("action_latency_ms"),
    }

    # 5. Fraud Syndicate Facts
    fraud_facts: Optional[Dict[str, Any]] = None
    if alert.fraud_context:
        fc = alert.fraud_context
        fraud_ring_meta = meta.get("fraud_ring", {}) if isinstance(meta.get("fraud_ring"), dict) else {}
        fraud_facts = {
            "primary_account": fc.account_id,
            "ring_id": fc.ring_id or fraud_ring_meta.get("ring_id"),
            "fraud_score": fc.fraud_score,
            "total_amount": fc.amount or fraud_ring_meta.get("total_amount"),
            "related_entities": fc.related_entities,
            "member_accounts": fraud_ring_meta.get("accounts", [fc.account_id] if fc.account_id else []),
            "shared_devices": fraud_ring_meta.get("devices", []),
            "shared_ips": fraud_ring_meta.get("ips", []),
            "shared_cards": fraud_ring_meta.get("cards", []),
            "merchants": fraud_ring_meta.get("merchants", []),
            "transaction_count": fraud_ring_meta.get("transaction_count"),
            "evidence": fraud_ring_meta.get("evidence", []),
            "backend": meta.get("detection_backend", "graphsage"),
        }
    elif "fraud_ring" in meta and isinstance(meta["fraud_ring"], dict):
        fraud_facts = meta["fraud_ring"]

    # 6. Compute Canonical SHA256 Context Hash
    raw_payload = {
        "alert_id": alert.id,
        "event_id": alert.event_id,
        "title": alert.title,
        "category": cat_str,
        "severity": sev_str,
        "confidence": alert.confidence_score,
        "detection": detection_facts,
        "threat_intel": threat_intel_facts,
        "mitre": mitre_facts,
        "soar": soar_facts,
        "fraud": fraud_facts,
    }
    canonical_str = json.dumps(raw_payload, sort_keys=True, default=str)
    context_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()

    return IncidentContext(
        alert_id=alert.id,
        event_id=alert.event_id,
        title=alert.title,
        category=cat_str,
        severity=sev_str,
        confidence_score=round(float(alert.confidence_score), 4),
        status=stat_str,
        timestamp=alert.timestamp.isoformat() if hasattr(alert.timestamp, "isoformat") else str(alert.timestamp),
        source=alert.source,
        detection=detection_facts,
        threat_intel=threat_intel_facts,
        mitre_attack=mitre_facts,
        soar=soar_facts,
        fraud=fraud_facts,
        context_hash=context_hash,
    )

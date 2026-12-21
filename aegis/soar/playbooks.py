"""Configuration-driven SOAR playbooks and deterministic matching engine."""

from typing import Any, Dict, List, Optional
from aegis.config.logging import get_logger
from aegis.schemas.alert import Alert
from aegis.soar.schemas import ActionType, ApprovalMode, SOARPlaybook, SOARPlaybookCondition

logger = get_logger("soar.playbooks")

# Built-in configuration-driven playbooks catalog
DEFAULT_PLAYBOOKS: List[SOARPlaybook] = [
    SOARPlaybook(
        id="pb-001-portscan",
        name="block_high_confidence_portscan",
        description="Autonomous perimeter IP block for high-confidence PortScan probes.",
        condition=SOARPlaybookCondition(
            attack_type="portscan",
            min_confidence=0.80,
            min_severity=70.0,
        ),
        actions=[ActionType.BLOCK_IP, ActionType.NOTIFY],
        approval=ApprovalMode.AUTO,
    ),
    SOARPlaybook(
        id="pb-002-c2-isolate",
        name="isolate_high_risk_c2",
        description="Analyst-approved host isolation for detected Command and Control beaconing.",
        condition=SOARPlaybookCondition(
            technique_id="T1071",
            min_severity=75.0,
        ),
        actions=[ActionType.ISOLATE_HOST, ActionType.NOTIFY],
        approval=ApprovalMode.ANALYST,
    ),
    SOARPlaybook(
        id="pb-003-dos-flood",
        name="block_dos_flood",
        description="Autonomous IP block for high-volume network denial of service floods.",
        condition=SOARPlaybookCondition(
            technique_id="T1498",
            min_severity=70.0,
        ),
        actions=[ActionType.BLOCK_IP, ActionType.NOTIFY],
        approval=ApprovalMode.AUTO,
    ),
    SOARPlaybook(
        id="pb-004-bruteforce",
        name="credential_bruteforce_defense",
        description="Automated IP block and Step-Up MFA challenge on credential brute force attacks.",
        condition=SOARPlaybookCondition(
            technique_id="T1110",
            min_severity=70.0,
        ),
        actions=[ActionType.BLOCK_IP, ActionType.MFA_REQUIRED, ActionType.NOTIFY],
        approval=ApprovalMode.AUTO,
    ),
    SOARPlaybook(
        id="pb-005-critical-anomaly",
        name="critical_behavioral_anomaly",
        description="Analyst-approved containment for high-deviation unknown behavioral anomalies.",
        condition=SOARPlaybookCondition(
            min_severity=85.0,
            min_anomaly_score=0.75,
        ),
        actions=[ActionType.ISOLATE_HOST, ActionType.NOTIFY],
        approval=ApprovalMode.ANALYST,
    ),
    SOARPlaybook(
        id="pb-006-fraud-protection",
        name="fraud_protection",
        description="Analyst-approved account freeze and MFA challenge on detected fraud clusters.",
        condition=SOARPlaybookCondition(
            alert_category="FRAUD",
            min_severity=65.0,
        ),
        actions=[ActionType.FREEZE_ACCOUNT, ActionType.MFA_REQUIRED],
        approval=ApprovalMode.ANALYST,
    ),
    SOARPlaybook(
        id="pb-007-notify-only",
        name="standard_soc_notification",
        description="Informational notification for moderate-severity events without destructive intervention.",
        condition=SOARPlaybookCondition(
            min_severity=25.0,
        ),
        actions=[ActionType.NOTIFY],
        approval=ApprovalMode.AUTO,
    ),
]


def match_playbooks(alert: Alert, catalog: Optional[List[SOARPlaybook]] = None) -> List[SOARPlaybook]:
    """Evaluate an Alert against the SOAR playbook catalog and return all matching playbooks.

    Evaluation checks:
      - Attack type (exact or substring)
      - MITRE Technique ID & Tactic ID
      - Alert Category
      - Minimum Detection Confidence
      - Minimum Composite Severity Score
      - Minimum Behavioral Anomaly Score
    """
    playbooks = catalog if catalog is not None else DEFAULT_PLAYBOOKS
    matched: List[SOARPlaybook] = []

    # Extract alert properties
    attack_type = (
        alert.metadata.get("attack_type")
        or (alert.title.split(":", 1)[1].strip() if ":" in alert.title else alert.title)
    ).lower()

    confidence = float(alert.confidence_score)
    severity_score = float(alert.metadata.get("enrichment", {}).get("severity_score", 0.0))
    if severity_score == 0.0:
        # Fallback to mapping from severity enum if enrichment not yet attached
        sev_map = {"LOW": 20.0, "MEDIUM": 45.0, "HIGH": 70.0, "CRITICAL": 90.0}
        severity_score = sev_map.get(alert.severity.value, 40.0)

    anomaly_score = float(alert.metadata.get("anomaly_score", 0.0))
    category_str = alert.category.value if hasattr(alert.category, "value") else str(alert.category)

    technique_ids = {m.technique_id for m in alert.mitre_attack} if alert.mitre_attack else set()
    tactic_ids = {m.tactic_id for m in alert.mitre_attack} if alert.mitre_attack else set()

    for pb in playbooks:
        if not pb.enabled:
            continue

        cond = pb.condition

        # 1. Attack type check
        if cond.attack_type:
            if cond.attack_type.lower() not in attack_type:
                continue

        # 2. Technique ID check
        if cond.technique_id:
            if cond.technique_id not in technique_ids:
                continue

        # 3. Tactic ID check
        if cond.tactic_id:
            if cond.tactic_id not in tactic_ids:
                continue

        # 4. Category check
        if cond.alert_category:
            if cond.alert_category.lower() not in category_str.lower():
                continue

        # 5. Threshold checks
        if cond.min_confidence is not None and confidence < cond.min_confidence:
            continue
        if cond.min_severity is not None and severity_score < cond.min_severity:
            continue
        if cond.min_anomaly_score is not None and anomaly_score < cond.min_anomaly_score:
            continue

        matched.append(pb)

    # If specific playbooks matched, filter out generic fallback if redundant
    if len(matched) > 1 and any(pb.id != "pb-007-notify-only" for pb in matched):
        matched = [pb for pb in matched if pb.id != "pb-007-notify-only"]

    return matched

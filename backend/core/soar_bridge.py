"""Bridge wiring reconstructed attack-chain entities into the retained aegis/soar/ engine."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    MitigationAction,
    MitreAttackMapping,
    ThreatIntelContext,
)
from aegis.soar.engine import SOAREngine
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS
from aegis.soar.schemas import ActionType, ApprovalMode, SOARPlaybook, SOARPlaybookCondition
from aegis.soar.state import SOARSandboxState
from backend.core.attack_graph import AttackGraphResult


# Cyber-native playbook catalog extending retained DEFAULT_PLAYBOOKS
_ACCOUNT_CONTAINMENT_PLAYBOOK = SOARPlaybook(
    id="pb-cyber-disable-user",
    name="disable_compromised_user",
    description="Analyst-approved user disable and automatic MFA step-up for compromised attack-chain accounts.",
    condition=SOARPlaybookCondition(
        alert_category="ANOMALOUS_ACCESS",
        min_severity=75.0,
    ),
    actions=[ActionType.DISABLE_USER, ActionType.MFA_REQUIRED, ActionType.NOTIFY],
    approval=ApprovalMode.ANALYST,
)

ATTACK_CHAIN_PLAYBOOKS: List[SOARPlaybook] = list(DEFAULT_PLAYBOOKS) + [_ACCOUNT_CONTAINMENT_PLAYBOOK]


def generate_chain_playbooks(
    graph_result: AttackGraphResult,
    sandbox: Optional[SOARSandboxState] = None,
) -> Dict[str, Any]:
    """Translate compromised attack-chain entities into SOAR Alerts and evaluate playbooks.

    - External attacker / exfiltration IPs → ``BLOCK_IP`` (AUTO)
    - Compromised hosts → ``ISOLATE_HOST`` (ANALYST approval required)
    - Compromised accounts/users → ``MFA_REQUIRED`` (AUTO) + ``DISABLE_USER`` (ANALYST approval required)
    """
    start_perf = time.perf_counter()
    store = sandbox or SOARSandboxState.get_instance()
    engine = SOAREngine(sandbox=store, playbooks=ATTACK_CHAIN_PLAYBOOKS)

    rc = graph_result.root_cause_summary
    all_actions: List[MitigationAction] = []
    alerts_evaluated: List[str] = []

    # 1. External attacker & exfiltration IPs -> AUTO BLOCK_IP
    for ip in sorted(set(rc.attacker_ips + rc.exfil_destinations)):
        alert = Alert(
            id=f"chain-ip-{ip.replace('.', '-')}",
            title=f"Attack Chain Perimeter Block: PortScan / Exfiltration ({ip})",
            description=f"External IP {ip} participated in reconstructed multi-stage attack chain.",
            source="attack_graph_correlator",
            category=AlertCategory.NETWORK_INTRUSION,
            severity=AlertSeverity.CRITICAL,
            confidence_score=0.95,
            threat_intel=ThreatIntelContext(source_ip=ip),
            mitre_attack=[
                MitreAttackMapping(
                    tactic_id="TA0007",
                    tactic_name="Discovery",
                    technique_id="T1046",
                    technique_name="Network Service Discovery",
                    confidence=0.95,
                )
            ],
            metadata={
                "attack_type": "portscan",
                "src_ip": ip,
                "enrichment": {"severity_score": 90.0},
            },
        )
        _, executed = engine.evaluate_and_execute(alert)
        alerts_evaluated.append(alert.id)
        all_actions.extend(executed)

    # 2. Compromised internal hosts -> PENDING ANALYST ISOLATE_HOST
    for host in rc.compromised_hosts:
        alert = Alert(
            id=f"chain-host-{host}",
            title=f"Attack Chain Host Compromise: C2 Activity ({host})",
            description=f"Host {host} exhibited multi-stage compromise across correlated alerts.",
            source="attack_graph_correlator",
            category=AlertCategory.MALWARE_C2,
            severity=AlertSeverity.CRITICAL,
            confidence_score=0.92,
            mitre_attack=[
                MitreAttackMapping(
                    tactic_id="TA0011",
                    tactic_name="Command and Control",
                    technique_id="T1071",
                    technique_name="Application Layer Protocol",
                    confidence=0.92,
                )
            ],
            metadata={
                "attack_type": "c2_beacon",
                "host": host,
                "enrichment": {"severity_score": 92.0},
            },
        )
        _, executed = engine.evaluate_and_execute(alert)
        alerts_evaluated.append(alert.id)
        all_actions.extend(executed)

    # 3. Compromised accounts/users -> AUTO MFA_REQUIRED + PENDING DISABLE_USER
    for user in rc.compromised_users:
        alert = Alert(
            id=f"chain-user-{user}",
            title=f"Attack Chain Compromised Account: {user}",
            description=f"Account {user} was used during credential access or lateral movement.",
            source="attack_graph_correlator",
            category=AlertCategory.ANOMALOUS_ACCESS,
            severity=AlertSeverity.CRITICAL,
            confidence_score=0.90,
            mitre_attack=[
                MitreAttackMapping(
                    tactic_id="TA0006",
                    tactic_name="Credential Access",
                    technique_id="T1110",
                    technique_name="Brute Force",
                    confidence=0.90,
                )
            ],
            metadata={
                "attack_type": "credential_compromise",
                "account_id": user,
                "user_id": user,
                "enrichment": {"severity_score": 88.0},
            },
        )
        _, executed = engine.evaluate_and_execute(alert)
        alerts_evaluated.append(alert.id)
        all_actions.extend(executed)

    runtime_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)

    # Fetch latest persisted actions for those chain alert IDs so repeated calls reflect approvals
    stored_actions = [
        a for a in store.get_actions(limit=500)
        if a.alert_id in set(alerts_evaluated)
    ]

    return {
        "alerts_evaluated": len(alerts_evaluated),
        "new_actions_created": len(all_actions),
        "actions": [a.model_dump(mode="json") for a in stored_actions],
        "runtime_ms": runtime_ms,
    }

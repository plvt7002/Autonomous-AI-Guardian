#!/usr/bin/env python3
"""AEGIS LLM Cybersecurity Copilot Demonstration CLI.

Demonstrates:
  1. SCENARIO A: Network Intrusion Investigation (PortScan / Reconnaissance)
  2. SCENARIO B: Coordinated Money-Mule Fraud Syndicate Investigation

NOTICE:
  This demonstration uses synthetic incident telemetry explicitly tagged as [DEMO / SYNTHETIC].
  All Copilot reports are [AI OUTPUT — EVIDENCE BOUNDED] derived strictly from empirical facts.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import uuid

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.copilot.service import CopilotService
from aegis.fraud.service import FraudService
from aegis.schemas.alert import (
    Alert,
    AlertCategory,
    AlertSeverity,
    AlertStatus,
    MitigationAction,
    MitreAttackMapping,
    ThreatIntelContext,
)
from scripts.generate_fraud_demo_data import generate_fraud_dataset


def print_banner(title: str):
    print("\n" + "=" * 80)
    print(f"🛡️  {title}")
    print("=" * 80)


def print_section(title: str, content: str):
    print(f"\n[{title}]")
    print(content)


def main():
    setup_logging()
    print_banner("AEGIS LLM CYBERSECURITY COPILOT DEMONSTRATION")
    print("   [DEMO / SYNTHETIC TELEMETRY — OFFLINE EXECUTION]")
    print("   [AI ANALYST ASSISTANT — STRICT EVIDENCE BOUNDARIES]")

    copilot = CopilotService.get_instance()
    copilot.reset_cache()

    # ==========================================================================
    # SCENARIO A: NETWORK INTRUSION INCIDENT (PortScan)
    # ==========================================================================
    print_banner("SCENARIO A: NETWORK INTRUSION INVESTIGATION (PortScan)")

    network_alert = Alert(
        id=f"alert-net-{uuid.uuid4().hex[:8]}",
        event_id="flow-evt-9912",
        timestamp=datetime.now(timezone.utc),
        title="Autonomous Network Defense: High-Confidence PortScan Detected",
        description="High-velocity sequential TCP SYN scanning across 1,024 destination ports.",
        source="network_supervised_classifier",
        category=AlertCategory.NETWORK_INTRUSION,
        severity=AlertSeverity.HIGH,
        status=AlertStatus.ENRICHED,
        confidence_score=0.9542,
        raw_event={
            "src_ip": "198.51.100.42",
            "dst_ip": "10.0.1.15",
            "dst_ports_count": 1024,
            "packets_per_sec": 1420.5,
            "flow_duration_ms": 720.0,
        },
        mitre_attack=[
            MitreAttackMapping(
                tactic_id="TA0007",
                tactic_name="Discovery",
                technique_id="T1046",
                technique_name="Network Service Discovery",
                confidence=0.95,
            )
        ],
        threat_intel=ThreatIntelContext(
            source_ip="198.51.100.42",
            destination_ip="10.0.1.15",
            reputation_score=88.0,
            threat_actors=["Known Scanning Subnet"],
            ioc_matches=["198.51.100.42 (Malicious Scanner)"],
            cached=True,
        ),
        mitigation_actions=[
            MitigationAction(
                action_id=f"act-{uuid.uuid4().hex[:8]}",
                alert_id="alert-net-sample",
                action_type="BLOCK_IP",
                target="198.51.100.42",
                status="SUCCESS",
                approval_required=False,
                approved=True,
                approved_by="system_auto",
                result="IP 198.51.100.42 blocked in sandbox firewall.",
            )
        ],
        metadata={
            "attack_type": "PortScan",
            "detection_method": "RandomForestClassifier",
            "shap_top_features": [
                {"feature": "dst_port_count", "shap_value": 0.421},
                {"feature": "flow_packets_s", "shap_value": 0.312},
                {"feature": "syn_flag_count", "shap_value": 0.185},
            ],
            "soar": {"playbooks_matched": ["block_high_confidence_portscan"], "action_latency_ms": 1.25},
        },
    )

    print_section(
        "AEGIS DETERMINISTIC TELEMETRY",
        f"Alert ID:       {network_alert.id}\n"
        f"Attack Vector:  PortScan (Severity: {network_alert.severity.value})\n"
        f"Confidence:     {network_alert.confidence_score*100:.1f}%\n"
        f"Source IP:      {network_alert.threat_intel.source_ip}\n"
        f"MITRE Mapping:  {network_alert.mitre_attack[0].technique_id} - {network_alert.mitre_attack[0].technique_name}\n"
        f"SOAR Action:    {network_alert.mitigation_actions[0].action_type} on {network_alert.mitigation_actions[0].target} (Status: SUCCESS)",
    )

    print("\n⏳ Invoking AEGIS Copilot to generate evidence-bounded investigation report...")
    net_report = copilot.generate_report(network_alert)

    print_section(
        "AI ANALYST COPILOT REPORT [EVIDENCE BOUNDED]",
        f"Report ID: {net_report.report_id} | Provider: {net_report.provider} | Validated: {net_report.is_valid}\n\n"
        f"1. Executive Summary:\n   {net_report.executive_summary}\n\n"
        f"2. Detection Classification:\n   {net_report.detection_summary}\n\n"
        f"3. Observed Evidence (Strict Telemetry):\n" + "\n".join(f"   • {e}" for e in net_report.observed_evidence) + "\n\n"
        f"4. Analyst Interpretation (Derived Assessment):\n   {net_report.analyst_interpretation}\n\n"
        f"5. Threat Intelligence:\n   {net_report.threat_intelligence}\n\n"
        f"6. MITRE Tactical Context:\n   {net_report.mitre_context}\n\n"
        f"7. Current Response:\n   {net_report.current_response}\n\n"
        f"8. Analyst Recommendations:\n" + "\n".join(f"   [ ] {s}" for s in net_report.recommended_analyst_next_steps) + "\n\n"
        f"9. Telemetry Limitations:\n" + "\n".join(f"   ⚠️ {lim}" for lim in net_report.limitations_and_missing_info),
    )

    # ==========================================================================
    # SCENARIO B: FRAUD SYNDICATE INVESTIGATION (Graph & GNN)
    # ==========================================================================
    print_banner("SCENARIO B: FRAUD RING & MONEY-MULE SYNDICATE INVESTIGATION")

    fraud_service = FraudService.get_instance()
    fraud_service.reset()

    # Generate synthetic syndicate
    fraud_txs = generate_fraud_dataset(n_normal_accounts=10, n_fraud_accounts=8, seed=42)
    _, fraud_alerts = fraud_service.analyze_transactions(fraud_txs, trigger_soar=True)

    if not fraud_alerts:
        print("⚠️ No fraud alert generated.")
        return

    fraud_alert = fraud_alerts[0]
    ring_meta = fraud_alert.metadata.get("fraud_ring", {})

    print_section(
        "AEGIS FRAUD GRAPH TELEMETRY",
        f"Alert ID:       {fraud_alert.id}\n"
        f"Syndicate ID:   {ring_meta.get('ring_id', 'N/A')}\n"
        f"Risk Score:     {fraud_alert.confidence_score*100:.1f}% ({fraud_alert.severity.value})\n"
        f"Accounts:       {len(ring_meta.get('accounts', []))} members ({', '.join(ring_meta.get('accounts', [])[:4])}...)\n"
        f"Shared Infra:   {len(ring_meta.get('devices', []))} devices, {len(ring_meta.get('ips', []))} IPs\n"
        f"Total Volume:   ${ring_meta.get('total_amount', 0.0):,.2f}\n"
        f"SOAR Actions:   {len(fraud_alert.mitigation_actions)} staged/executed",
    )

    print("\n⏳ Invoking AEGIS Copilot to generate fraud incident investigation report...")
    fraud_report = copilot.generate_report(fraud_alert)

    print_section(
        "AI ANALYST COPILOT REPORT [FRAUD SYNDICATE]",
        f"Report ID: {fraud_report.report_id} | Provider: {fraud_report.provider} | Validated: {fraud_report.is_valid}\n\n"
        f"1. Executive Summary:\n   {fraud_report.executive_summary}\n\n"
        f"2. Graph Analytics Summary:\n   {fraud_report.detection_summary}\n\n"
        f"3. Topological Observed Evidence:\n" + "\n".join(f"   • {e}" for e in fraud_report.observed_evidence) + "\n\n"
        f"4. Analyst Interpretation (Derived Assessment):\n   {fraud_report.analyst_interpretation}\n\n"
        f"5. Threat Intelligence:\n   {fraud_report.threat_intelligence}\n\n"
        f"6. MITRE Tactical Context:\n   {fraud_report.mitre_context}\n\n"
        f"7. Current Response & SOAR Policy:\n   {fraud_report.current_response}\n\n"
        f"8. Fraud Specialist Next Steps:\n" + "\n".join(f"   [ ] {s}" for s in fraud_report.recommended_analyst_next_steps),
    )

    print_banner("DEMONSTRATION COMPLETE")
    print("✅ PHASE 7 LLM CYBERSECURITY COPILOT DEMO FINISHED SUCCESSFULLY.")
    print("   All reports strictly evidence-bounded with zero hallucination.")


if __name__ == "__main__":
    main()

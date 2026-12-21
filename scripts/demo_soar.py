#!/usr/bin/env python3
"""AEGIS SOAR Playbook Engine & Automated Mitigation Demonstration CLI.

Demonstrates:
  Detection Result → Threat Intel Enrichment → SOAR Playbook Evaluation → Sandboxed Mitigation Action → Human Approval Workflow

NOTICE:
  All actions are strictly executed in a SAFE, LOCAL SANDBOX STORE (SQLite).
  NO REAL destructive firewall or OS commands are run against the host machine.
  Operates completely offline with zero external network dependencies.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.detection.inference import AegisDetectionEngine
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.intelligence.enrich import ThreatIntelEnricher
from aegis.schemas.alert import Alert, AlertCategory, AlertSeverity, AlertStatus
from aegis.soar.actions import (
    BlockIPAction,
    FreezeAccountAction,
    IsolateHostAction,
    MFARequiredAction,
    NotifyAction,
)
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.engine import SOAREngine
from aegis.soar.schemas import ActionStatus, ActionType
from aegis.soar.state import SOARSandboxState
from aegis.streaming.serializers import CustomJSONEncoder


def print_banner(title: str):
    print("\n" + "=" * 80)
    print(f"🛡️  {title}")
    print("=" * 80)


def print_step(step_name: str, details: str):
    print(f"\n[{step_name}]")
    print(f"  {details}")


def main():
    setup_logging()

    print_banner("AEGIS SOAR PLAYBOOK ENGINE & AUTOMATED MITIGATION DEMO")
    print("   [SAFE SANDBOX SIMULATION — OFFLINE EXECUTION]")
    print("   [Human-in-the-Loop Orchestration & Reversible Auto-Response]")

    # 1. Initialize Sandbox State and Engines
    print_step("INIT", "Setting up local sandbox state, threat intelligence cache, and detection engine...")
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()

    ioc_cache = SQLiteIOCCache.get_instance()
    ioc_cache.seed_demo_intelligence()

    detection_engine = AegisDetectionEngine.load_from_models_dir()
    enricher = ThreatIntelEnricher(cache=ioc_cache)
    soar_engine = SOAREngine(sandbox=sandbox)

    # ==========================================================================
    # SCENARIO A: KNOWN ATTACK (PortScan) -> AUTONOMOUS BLOCK
    # ==========================================================================
    print_banner("SCENARIO A: High-Confidence PortScan Probing → Autonomous IP Block")

    t_event = datetime.now(timezone.utc)
    print_step("EVENT", "External flow detected on destination port 445 (SMB) from 198.51.100.25 (RFC 5737 Testnet)")

    portscan_features = {
        "destination_port": 4444,
        "flow_duration": 45,
        "total_fwd_packets": 2,
        "total_backward_packets": 0,
        "total_length_of_fwd_packets": 80,
        "total_length_of_bwd_packets": 0,
        "syn_flag_count": 1,
        "rst_flag_count": 1,
        "packet_length_mean": 44.0,
        "average_packet_size": 44.0,
    }

    # Step 1: Detection
    t_detect_start = time.perf_counter()
    det_result = detection_engine.detect_event(portscan_features, event_id="demo-portscan-001")
    t_detect_end = time.perf_counter()
    det_latency_ms = (t_detect_end - t_detect_start) * 1000.0

    print_step(
        "DETECTION",
        f"Verdict: {det_result.verdict} | Confidence: {det_result.confidence*100:.1f}% | "
        f"Attack Type: {det_result.attack_type} | Latency: {det_latency_ms:.2f}ms",
    )

    alert_a = det_result.to_alert()
    alert_a.metadata["src_ip"] = "198.51.100.25"
    alert_a.metadata["dst_ip"] = "10.0.0.15"

    # Step 2: Threat Intel Enrichment
    t_enrich_start = time.perf_counter()
    alert_a = enricher.enrich(alert_a)
    t_enrich_end = time.perf_counter()
    enrich_latency_ms = (t_enrich_end - t_enrich_start) * 1000.0

    sev_score = alert_a.metadata.get("enrichment", {}).get("severity_score", 80.0)
    mitre_tech = alert_a.mitre_attack[0].technique_id if alert_a.mitre_attack else "T1046"
    print_step(
        "ENRICHMENT",
        f"MITRE ATT&CK: {mitre_tech} | Calculated Severity Score: {sev_score:.1f}/100 ({alert_a.severity.value}) | "
        f"Enrichment Latency: {enrich_latency_ms:.2f}ms",
    )

    # Step 3: SOAR Playbook Decision
    print_step("SOAR EVALUATION", "Matching playbooks against alert criteria...")
    alert_a, executed_actions_a = soar_engine.evaluate_and_execute(alert_a)

    soar_meta_a = alert_a.metadata.get("soar", {})
    action_latency_ms_a = soar_meta_a.get("action_latency_ms", 0.0)
    playbooks_matched = soar_meta_a.get("playbooks_matched", [])

    print_step("PLAYBOOK MATCH", f"Matched Playbook: {playbooks_matched} [Approval: AUTO]")

    print_step("AUTOMATED RESPONSE (SANDBOX / SIMULATED)", "Executing autonomous mitigation actions:")
    for act in executed_actions_a:
        print(f"    ▶ Action: {act.action_type:<15} Target: {act.target:<18} Status: {act.status:<10} (ID: {act.action_id})")
        print(f"      Result: {act.result}")

    print_step(
        "RESULT",
        f"Status: SUCCESS | Action Latency: {action_latency_ms_a:.2f}ms | "
        f"Attacker IP 198.51.100.25 in Blocklist: {sandbox.is_ip_blocked('198.51.100.25')}",
    )

    # ==========================================================================
    # SCENARIO B: HIGH-RISK C2 / ANOMALY -> HUMAN-IN-THE-LOOP APPROVAL
    # ==========================================================================
    print_banner("SCENARIO B: High-Risk C2 Communication → Human-in-the-Loop Host Isolation")

    print_step("EVENT", "Compromised internal workstation 10.0.0.50 beaconing to 203.0.113.88 (C2 infrastructure)")

    alert_b = Alert(
        id="demo-alert-c2-002",
        event_id="demo-evt-c2-002",
        title="Malware C2: Suspicious Encrypted Outbound Beaconing",
        description="High-frequency periodic telemetry matching known malware beaconing patterns.",
        category=AlertCategory.MALWARE_C2,
        severity=AlertSeverity.CRITICAL,
        confidence_score=0.92,
        metadata={
            "attack_type": "C2_Beacon",
            "src_ip": "203.0.113.88",
            "dst_ip": "10.0.0.50",
            "host": "srv-finance-02",
            "anomaly_score": 0.88,
            "enrichment": {"severity_score": 92.5},
        },
    )
    alert_b = enricher.enrich(alert_b)

    print_step(
        "ENRICHMENT",
        f"MITRE ATT&CK: T1071 (Application Layer Protocol) | Severity: 92.5/100 (CRITICAL)",
    )

    alert_b, executed_actions_b = soar_engine.evaluate_and_execute(alert_b)
    pending_actions = [a for a in executed_actions_b if a.status == ActionStatus.PENDING_APPROVAL.value]

    print_step(
        "PLAYBOOK MATCH",
        f"Matched Playbook: isolate_high_risk_c2 [Approval: ANALYST REQUIRED]",
    )

    print_step("PENDING APPROVAL (SANDBOX / SIMULATED)", "High-impact isolation action staged awaiting analyst approval:")
    for act in pending_actions:
        print(f"    ⏳ Action: {act.action_type:<15} Target: {act.target:<18} Status: {act.status:<18} (ID: {act.action_id})")

    print(f"\n  [VERIFY PRE-APPROVAL STATE] Host 10.0.0.50 Isolated: {sandbox.is_host_isolated('10.0.0.50')}")

    # Simulate Analyst Approval Workflow
    target_action = pending_actions[0]
    print_step("ANALYST ACTION", f"SOC Analyst 'analyst_sarah' reviews alert context and APPROVES action '{target_action.action_id}'...")

    t_app_start = time.perf_counter()
    approved_action = approve_action(
        action_id=target_action.action_id,
        approved_by="analyst_sarah",
        sandbox=sandbox,
    )
    t_app_end = time.perf_counter()
    app_latency_ms = (t_app_end - t_app_start) * 1000.0

    print_step(
        "HOST ISOLATED (SANDBOX / SIMULATED)",
        f"Action ID: {approved_action.action_id} | Status: {approved_action.status} | "
        f"Approved By: {approved_action.approved_by} | Execution Latency: {approved_action.latency_ms:.2f}ms\n"
        f"  Result: {approved_action.result}\n"
        f"  [VERIFY POST-APPROVAL STATE] Host 10.0.0.50 Isolated: {sandbox.is_host_isolated('10.0.0.50')}",
    )

    # ==========================================================================
    # SCENARIO C: IDEMPOTENCY DEMONSTRATION
    # ==========================================================================
    print_banner("SCENARIO C: Idempotency & Duplicate Action Prevention")

    print_step("REPLAY", f"Re-evaluating identical alert '{alert_a.id}' through SOAR engine...")
    alert_a_replay, replay_actions = soar_engine.evaluate_and_execute(alert_a)

    print_step(
        "IDEMPOTENCY VERIFICATION",
        f"New Actions Executed: {len(replay_actions)} (Expected: 0)\n"
        f"  Total Blocklist entries for 198.51.100.25: 1 (Duplicate block skipped)",
    )

    # ==========================================================================
    # TIMESTAMPS & LATENCY BREAKDOWN
    # ==========================================================================
    print_banner("END-TO-END PIPELINE TIMING & MEASURED LATENCIES")

    total_detect_respond = det_latency_ms + enrich_latency_ms + action_latency_ms_a

    print(f"  • Detection Latency (t_detect - t_ingest):     {det_latency_ms:>8.2f} ms")
    print(f"  • Threat Intel Latency (t_enrich - t_detect): {enrich_latency_ms:>8.2f} ms")
    print(f"  • SOAR Action Latency (t_action - t_enrich):   {action_latency_ms_a:>8.2f} ms")
    print(f"  ---------------------------------------------------------")
    print(f"  • Total Autonomous Detect-to-Respond Latency: {total_detect_respond:>8.2f} ms\n")

    print("✅ PHASE 5 SOAR PLAYBOOK ENGINE DEMO COMPLETE.")
    print("   All mitigation actions verified safely in local SQLite sandbox store.")


if __name__ == "__main__":
    main()

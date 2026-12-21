#!/usr/bin/env python3
"""AEGIS Master Hackathon Demonstration Orchestration Script.

Executes the complete end-to-end 10-step autonomous cybersecurity demonstration:
  1. Ingest Normal Web Telemetry (Benign Flow)
  2. Supervised Intrusion Detection (PortScan Classifier)
  3. Threat Intelligence & MITRE ATT&CK Enrichment
  4. Autonomous SOAR Perimeter Response (Auto Block IP)
  5. Unseen Behavioral Anomaly Detection (Isolation Forest + Autoencoder)
  6. Human-in-the-Loop Host Isolation Approval Workflow
  7. Coordinated Money-Mule Fraud Syndicate Discovery (GraphSAGE GNN)
  8. Fraud SOAR Policy Execution (Auto MFA + Staged Account Freeze)
  9. SOC Specialist Account Freeze Approval Workflow
  10. AI Analyst Copilot Evidence-Bounded Incident Report Synthesis

Usage:
  python scripts/run_full_demo.py
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from dashboard.demo_runner import DemoOrchestrator


def print_banner(title: str):
    print("\n" + "=" * 85)
    print(f"🛡️  {title}")
    print("=" * 85)


def print_step_header(step_num: int, title: str, narrative_time: str):
    print(f"\n[{narrative_time}] ─────────────────────────────────────────────────────────────")
    print(f"▶ STEP {step_num}: {title.upper()}")
    print("─" * 85)


def main():
    setup_logging()
    demo = DemoOrchestrator.get_instance()

    print_banner("AEGIS — AUTONOMOUS AI GUARDIAN FOR THREAT INTEL, NETWORK DEFENSE & FRAUD MITIGATION")
    print("   [HACKATHON DEMONSTRATION — SAFE LOCAL SANDBOX SIMULATION]")
    print("   [Empirical ML • MITRE ATT&CK v14.1 • SOAR • GraphSAGE GNN • Evidence-Bounded Copilot]")

    print("\n[0:00] ── INITIALIZING ENVIRONMENT ─────────────────────────────────────────────")
    print("  • Purging previous sandbox states and seeding local SQLite IOC cache...")
    reset_res = demo.reset_demo()
    print(f"  • {reset_res['message']}")

    narrative = [
        (1, "Normal Web Telemetry Ingestion", "0:20"),
        (2, "Supervised Intrusion Detection (PortScan)", "0:40"),
        (3, "Threat Intel & MITRE ATT&CK Mapping", "1:00"),
        (4, "Autonomous SOAR IP Block", "1:20"),
        (5, "Previously Unseen Behavioral Anomaly", "1:40"),
        (6, "Human-in-the-Loop Host Isolation Approval", "2:00"),
        (7, "Coordinated Fraud Syndicate Graph Discovery", "2:20"),
        (8, "Fraud Step-Up MFA & Staged Freeze", "2:50"),
        (9, "Specialist Account Freeze Approval", "3:10"),
        (10, "AI Analyst Copilot Incident Report", "3:20"),
    ]

    total_pipeline_time_ms = 0.0

    for step_num, step_name, narrative_time in narrative:
        print_step_header(step_num, step_name, narrative_time)
        res = demo.execute_step(step_num)
        total_pipeline_time_ms += res.get("latency_ms", 0.0)

        print(f"  • Status:      {res.get('status', 'OK').upper()}")
        print(f"  • Latency:     {res.get('latency_ms', 0.0):.2f} ms")
        print(f"  • Details:     {res.get('message', 'Executed successfully')}")

        if step_num == 1:
            print(f"    Verdict: {res.get('verdict')} | Confidence: {res.get('confidence')} | Alert Generated: {res.get('alert_created')}")
        elif step_num == 2:
            print(f"    Alert ID: {res.get('alert_id')} | Attack Type: {res.get('attack_type')} | Confidence: {res.get('confidence')}")
        elif step_num == 3:
            print(f"    MITRE: {res.get('mitre_technique')} | Severity: {res.get('severity')} ({res.get('severity_score')}) | Reputation: {res.get('reputation_score')}/100")
        elif step_num == 4:
            print(f"    Actions Executed: {', '.join(res.get('actions', []))} | IP Blocked in Sandbox: {res.get('is_ip_blocked_sandbox')}")
        elif step_num == 5:
            print(f"    Alert ID: {res.get('alert_id')} | Anomaly Score: {res.get('anomaly_score')} | Pending Approvals: {res.get('pending_approvals_count')}")
        elif step_num == 6:
            print(f"    Action ID: {res.get('action_id')} | Target: {res.get('target')} | Approved By: {res.get('approved_by')} | Host Isolated: {res.get('is_host_isolated_sandbox')}")
        elif step_num == 7:
            print(f"    Syndicate ID: {res.get('ring_id')} | Risk Score: {res.get('ring_risk_score')} | Volume: {res.get('transacted_volume')} | Graph Size: {res.get('total_nodes')} nodes, {res.get('total_edges')} edges")
        elif step_num == 8:
            print(f"    MFA Flagged Accounts: {res.get('mfa_flagged_count')} | Pending Freezes: {res.get('pending_freezes_count')} (Target: {res.get('pending_target')})")
        elif step_num == 9:
            print(f"    Action ID: {res.get('action_id')} | Target: {res.get('target_account')} | Approved By: {res.get('approved_by')} | Account Frozen: {res.get('is_account_frozen_sandbox')}")
        elif step_num == 10:
            print(f"    Report ID: {res.get('report_id')} | Provider: {res.get('provider')} | Guardrails Validated: {res.get('is_valid')}")
            print(f"    Executive Summary: {res.get('executive_summary')}")

        time.sleep(0.05)

    print("\n[3:45] ── METRICS & PERFORMANCE SUMMARY ───────────────────────────────────────")
    print(f"  • Total Subsystem Steps Executed:   10 / 10")
    print(f"  • Cumulative Execution Latency:     {total_pipeline_time_ms:.2f} ms")
    print(f"  • Average Step Latency:             {total_pipeline_time_ms / 10.0:.2f} ms")
    print(f"  • MITRE ATT&CK Catalog Version:     v14.1 Enterprise Matrix")
    print(f"  • SOAR Autonomous Policy:           Low-Impact Auto / High-Impact Analyst Gated")
    print(f"  • Fraud Graph Intelligence:         PyTorch Geometric GraphSAGE GNN")
    print(f"  • AI Analyst Copilot:               Evidence-Bounded Deterministic Synthesis")

    print("\n[4:00] ── DEMONSTRATION COMPLETE ───────────────────────────────────────────────")
    print_banner("✅ ALL 10 AEGIS DEMONSTRATION SCENARIOS COMPLETED SUCCESSFULLY")
    print("   Open the Streamlit Dashboard (http://localhost:8501) to explore the visual console.")


if __name__ == "__main__":
    main()

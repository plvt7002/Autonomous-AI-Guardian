#!/usr/bin/env python3
"""AEGIS Fraud Ring Detection & Graph Neural Network Demonstration CLI.

Demonstrates:
  Transactions → Entity Graph Construction → GraphSAGE / Baseline Risk Scoring →
  Coordinated Fraud Ring Discovery → Fraud Alert Generation → SOAR Mitigation (MFA & Analyst-Approved Freeze)

NOTICE:
  This demonstration uses synthetic transaction data explicitly tagged as [DEMO / SYNTHETIC].
  All account freezes and MFA actions are simulated safely in the local SQLite sandbox store.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.fraud.service import FraudService
from aegis.soar.approval import approve_action
from aegis.soar.schemas import ActionStatus
from aegis.soar.state import SOARSandboxState
from scripts.generate_fraud_demo_data import generate_fraud_dataset


def print_banner(title: str):
    print("\n" + "=" * 80)
    print(f"🛡️  {title}")
    print("=" * 80)


def print_step(step_name: str, details: str):
    print(f"\n[{step_name}]")
    print(f"  {details}")


def main():
    setup_logging()

    print_banner("AEGIS FRAUD RING DETECTION & GRAPH NEURAL NETWORK DEMO")
    print("   [DEMO / SYNTHETIC FRAUD DATA — OFFLINE EXECUTION]")
    print("   [Heterogeneous Graph Analytics + GraphSAGE GNN + Human-in-the-Loop SOAR]")

    # 1. Initialize State & Service
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()

    service = FraudService()
    service.reset()

    # 2. Ingest Normal Consumer Transactions
    print_step("STEP 1: NORMAL TRANSACTION INGESTION", "Ingesting 75 legitimate consumer transactions across 25 accounts...")
    all_txs = generate_fraud_dataset(n_normal_accounts=25, n_fraud_accounts=9, seed=42)
    normal_txs = [t for t in all_txs if not t.is_fraud]
    fraud_txs = [t for t in all_txs if t.is_fraud]

    result_normal, alerts_normal = service.analyze_transactions(normal_txs, trigger_soar=False)

    print(f"  • Ingested {len(normal_txs)} normal transactions.")
    print(f"  • Graph Size: {result_normal.total_nodes} nodes, {result_normal.total_edges} edges.")
    print(f"  • Fraud Rings Detected: {len(result_normal.rings)} (Expected: 0)")
    print(f"  • Active Detector Backend: {result_normal.backend}")

    # 3. Inject Coordinated Fraud Syndicate
    print_step(
        "STEP 2: INJECTING SYNTHETIC FRAUD RING",
        "Injecting 30 transactions from a coordinated money-mule syndicate (9 accounts, 3 shared devices, 2 shared IPs)...",
    )

    t_start = time.perf_counter()
    result_fraud, alerts_fraud = service.analyze_transactions(fraud_txs, trigger_soar=True)
    t_end = time.perf_counter()
    analysis_latency_ms = (t_end - t_start) * 1000.0

    print_step(
        "GRAPH UPDATED",
        f"Total Graph Size: {result_fraud.total_nodes} nodes, {result_fraud.total_edges} edges | Analysis Latency: {analysis_latency_ms:.2f}ms",
    )

    # 4. Display Discovered Fraud Rings
    print_step("FRAUD DETECTION & RING DISCOVERY", f"Discovered {len(result_fraud.rings)} high-confidence coordinated fraud ring(s):")

    if not result_fraud.rings:
        print("  ⚠️ No rings discovered.")
        return

    ring = result_fraud.rings[0]
    print(f"\n  ▶ Fraud Ring ID:      {ring.ring_id}")
    print(f"    Risk Score:         {ring.risk_score * 100:.1f}% ({ring.risk_level.value})")
    print(f"    Detection Backend:  {result_fraud.backend}")
    print(f"    Member Accounts:    {', '.join(ring.accounts[:5])} (+{len(ring.accounts)-5} more)" if len(ring.accounts) > 5 else f"    Member Accounts:    {', '.join(ring.accounts)}")
    print(f"    Shared Devices:     {', '.join(ring.devices)}")
    print(f"    Shared IPs:         {', '.join(ring.ips)}")
    print(f"    Target Merchants:   {', '.join(ring.merchants)}")
    print(f"    Transactions:       {ring.transaction_count} operations")
    print(f"    Total Transacted:   ${ring.total_amount:,.2f}")
    print("\n    Evidence Graph Structure:")
    for ev in ring.evidence:
        print(f"      • {ev}")

    # 5. SOAR Mitigation Workflow
    print_banner("FRAUD SOAR MITIGATION & HUMAN-IN-THE-LOOP APPROVAL")

    if alerts_fraud:
        fraud_alert = alerts_fraud[0]
        print_step(
            "ALERT GENERATED",
            f"Title: {fraud_alert.title}\n"
            f"  Severity: {fraud_alert.severity.value} | Confidence: {fraud_alert.confidence_score*100:.1f}% | "
            f"Primary Account: {fraud_alert.fraud_context.account_id if fraud_alert.fraud_context else 'N/A'}",
        )

        print_step("PLAYBOOK EVALUATION", "Matched Playbook: fraud_protection [Policy: Analyst Approval for Freeze]")

        pending_actions = [a for a in fraud_alert.mitigation_actions if a.status == "PENDING_APPROVAL"]
        auto_actions = [a for a in fraud_alert.mitigation_actions if a.status == "SUCCESS"]

        print_step("ACTIONS STAGED (SANDBOX / SIMULATED)", "Executed & Staged Actions:")
        for act in auto_actions:
            print(f"    ▶ Action: {act.action_type:<18} Target: {act.target:<20} Status: SUCCESS (Auto Reversible)")
        for act in pending_actions:
            print(f"    ⏳ Action: {act.action_type:<18} Target: {act.target:<20} Status: PENDING_APPROVAL (Analyst Gated)")

        primary_acc = fraud_alert.fraud_context.account_id if fraud_alert.fraud_context else ring.accounts[0]
        print(f"\n  [VERIFY PRE-APPROVAL STATE] Account '{primary_acc}' Frozen: {sandbox.is_account_frozen(primary_acc)}")

        # 6. Simulate Analyst Approval
        if pending_actions:
            freeze_action_rec = pending_actions[0]
            print_step(
                "ANALYST ACTION",
                f"Fraud Specialist 'analyst_maya' reviews syndicate topology and APPROVES action '{freeze_action_rec.action_id}'...",
            )

            approved_act = approve_action(
                action_id=freeze_action_rec.action_id,
                approved_by="analyst_maya",
                sandbox=sandbox,
            )

            print_step(
                "ACCOUNT FROZEN (SANDBOX / SIMULATED)",
                f"Action ID: {approved_act.action_id} | Status: {approved_act.status} | "
                f"Approved By: {approved_act.approved_by} | Latency: {approved_act.latency_ms:.2f}ms\n"
                f"  Result: {approved_act.result}\n"
                f"  [VERIFY POST-APPROVAL STATE] Account '{approved_act.target}' Frozen: {sandbox.is_account_frozen(approved_act.target)}",
            )

    print_banner("DEMONSTRATION COMPLETE")
    print("✅ PHASE 6 FRAUD RING DETECTION DEMO FINISHED SUCCESSFULLY.")
    print("   All entity graph topologies and mitigation actions safely executed in sandbox.")


if __name__ == "__main__":
    main()

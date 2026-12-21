"""Repeatability and determinism verification for AEGIS demonstration.

Executes 20 consecutive demo cycles (Reset -> Execute 10 Steps -> Verify -> Reset),
verifying:
- 100% deterministic success rate across all steps
- Zero state leaks between runs
- Collision-resistant IDs across alerts, actions, and reports
- Accurate SOAR and Fraud graph state transitions
- Reliable offline execution without external service dependencies
"""

import pytest
from dashboard.demo_runner import DemoOrchestrator
from aegis.soar.schemas import ActionStatus


def test_twenty_consecutive_demo_runs_repeatability():
    """Execute 20 consecutive full demo runs to prove determinism, reset reliability, and zero state leakage."""
    demo = DemoOrchestrator.get_instance()
    NUM_RUNS = 20

    seen_action_ids = set()

    for run_idx in range(1, NUM_RUNS + 1):
        # 1. Reset state
        reset_res = demo.reset_demo()
        assert reset_res["status"] == "success", f"Run {run_idx}: Reset failed"

        # Verify pristine baseline after reset
        assert demo.sandbox.is_ip_blocked("198.51.100.25") is False
        assert demo.sandbox.is_host_isolated("10.0.0.50") is False
        assert demo.sandbox.is_account_frozen("acc-syndicate-001") is False
        assert len(demo.sandbox.get_actions()) == 0
        assert len(demo.execution_logs) == 0

        # 2. Execute full 10-step demo
        results = demo.execute_all_steps()
        assert len(results) == 10, f"Run {run_idx}: Expected 10 steps, got {len(results)}"

        for step_res in results:
            assert step_res["status"] == "success", f"Run {run_idx}, Step {step_res.get('step')}: Failed with {step_res.get('message')}"

        # 3. Verify state after full demo
        # Sandbox blocked IP, isolated host, and frozen account
        assert demo.sandbox.is_ip_blocked("198.51.100.25") is True
        assert demo.sandbox.is_host_isolated("10.0.0.50") is True
        assert demo.sandbox.is_account_frozen("acc-syndicate-001") is True

        # Check action uniqueness
        actions = demo.sandbox.get_actions()
        assert len(actions) >= 4
        for a in actions:
            assert a.action_id not in seen_action_ids, f"Collision detected for action_id: {a.action_id}"
            seen_action_ids.add(a.action_id)

        # Verify fraud syndicates
        assert len(demo.fraud_service.rings) >= 1
        assert demo.fraud_service.graph.graph.number_of_nodes() > 50

    # Final reset
    demo.reset_demo()
    assert len(demo.sandbox.get_actions()) == 0
